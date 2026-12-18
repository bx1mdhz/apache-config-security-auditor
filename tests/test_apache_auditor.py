import hashlib
import io
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from checker import (audit_text, directives_named, grade_for, last_value,
                     parse_config, redact)
from demo_data import DEMO_CONFIGS, run_demo
from report import to_markdown
import db as dbmod

ROOT = os.path.join(os.path.dirname(__file__), "..")


def titles(result):
    return " | ".join(f["title"] for f in result["findings"])


def has(result, needle):
    return needle.lower() in titles(result).lower()


def audit(body):
    return audit_text(body, "test")


# --------------------------------------------------------------------- demos
def test_demo_good_scores_100():
    r = run_demo("good")
    assert r["score"] == 100 and r["grade"] == "A" and r["findings"] == []


def test_demo_mixed_is_in_the_middle():
    r = run_demo("mixed")
    assert r["score"] == 70 and r["grade"] == "C" and r["findings"]


def test_demo_bad_scores_zero():
    r = run_demo("bad")
    assert r["score"] == 0 and r["grade"] == "F"
    assert len(r["findings"]) >= 25
    assert r["counts"]["critical"] >= 5
    scores = [run_demo(k)["score"] for k in ("good", "mixed", "bad")]
    assert scores == sorted(scores, reverse=True)


def test_demo_unknown_key():
    assert run_demo("nope") is None
    assert set(DEMO_CONFIGS) == {"good", "mixed", "bad"}


def test_bad_demo_secrets_are_redacted():
    blob = str(run_demo("bad")["findings"])
    for fake in ("fake-secret-value-12345", "fake-password-123"):
        assert fake not in blob
    assert "[REDACTED]" in blob


def test_demo_summary_facts():
    cfg = run_demo("good")["config"]
    assert cfg["ssl_enabled"] is True
    assert "/var/www/html" in cfg["document_roots"]
    assert any("443" in v for v in cfg["virtual_hosts"])
    assert "headers_module" in cfg["modules_loaded"]


# -------------------------------------------------------------------- parser
def test_parser_directives_and_sections():
    p = parse_config("ServerTokens Prod\n<Directory /var/www>\n"
                     "    Options -Indexes\n</Directory>\n")
    assert last_value(p, "servertokens") == "Prod"
    assert p["summary"]["section_count"] == 1
    assert directives_named(p, "options")[0]["section"]["arg"] == "/var/www"


def test_parser_comments_and_quoted_hash():
    p = parse_config('# ServerTokens Full\nServerName "ex#ample.com" # hi\n')
    assert directives_named(p, "servertokens") == []
    assert "ex#ample.com" in last_value(p, "servername")


def test_parser_line_continuation():
    p = parse_config("Header always set X-Test \\\n    \"value\"\n")
    assert len(directives_named(p, "header")) == 1


def test_parser_unbalanced_sections():
    assert parse_config("<Directory /x>\nOptions None\n")["unbalanced"]
    assert has(audit("<Directory /x>\nOptions None\n"), "Unbalanced")
    assert has(audit("</Directory>\nServerTokens Prod\n"), "Unbalanced")


def test_parser_case_insensitive_directives():
    assert not has(audit("SERVERTokens prod\n"), "ServerTokens")


def test_empty_input_raises():
    with pytest.raises(ValueError):
        audit_text("   \n # only a comment is still text? no: spaces\n".strip()
                   .replace("# only a comment is still text? no: spaces", ""))


@pytest.mark.parametrize("score,grade", [(100, "A"), (90, "A"), (89, "B"),
                                         (75, "B"), (74, "C"), (60, "C"),
                                         (59, "D"), (40, "D"), (39, "F"),
                                         (0, "F")])
def test_grade_boundaries(score, grade):
    assert grade_for(score) == grade


def test_redact_secret_shapes():
    assert "hunter2" not in redact("password=hunter2")
    assert "abc123" not in redact("https://user:abc123@example.com/")
    assert redact("") == ""


def test_findings_sorted_and_evidence_has_line():
    r = audit("ServerTokens Prod\nUser root\nTraceEnable Extended\n")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ranks = [order[f["severity"]] for f in r["findings"]]
    assert ranks == sorted(ranks)
    root = [f for f in r["findings"] if "root" in f["title"]][0]
    assert root["evidence"].startswith("line 2:")


def test_audit_name_is_preserved():
    assert audit_text("LimitRequestLine 8190\n", "Mine")["name"] == "Mine"


def test_score_never_below_zero():
    assert audit("User root\nProxyRequests On\nTraceEnable Extended\n"
                 "ServerTokens Full\n")["score"] == 0


# -------------------------------------------------------------------- checks
CASES = [
    # (snippet, title needle, should_be_present)
    ("ServerTokens Full\n", "ServerTokens Full leaks", True),
    ("ServerTokens OS\n", "leaks version/OS", True),
    ("ServerTokens Minimal\n", "still leaks version", True),
    ("ServerTokens Prod\n", "ServerTokens", False),
    ("ServerName x\n", "ServerTokens not set", True),
    ("ServerSignature On\n", "ServerSignature is On", True),
    ("ServerSignature Off\n", "ServerSignature", False),
    ("TraceEnable On\n", "TraceEnable is On", True),
    ("TraceEnable Extended\n", "TraceEnable Extended", True),
    ("TraceEnable Off\n", "TraceEnable", False),
    ("FileETag All\n", "FileETag includes inode", True),
    ("FileETag None\n", "FileETag", False),
    ("HostnameLookups On\n", "HostnameLookups On", True),
    ("UseCanonicalName On\n", "UseCanonicalName On", True),
    ("DirectorySlash Off\n", "DirectorySlash Off", True),
    ("Options Indexes\n", "Directory listing enabled", True),
    ("Options +Indexes\n", "Directory listing enabled", True),
    ("Options -Indexes -FollowSymLinks\n", "Directory listing", False),
    ("Options ExecCGI\n", "CGI execution enabled", True),
    ("Options Includes\n", "Server-side includes", True),
    ("Options FollowSymLinks\n", "FollowSymLinks", True),
    ("Options SymLinksIfOwnerMatch\n", "FollowSymLinks", False),
    ("Options MultiViews\n", "MultiViews", True),
    ("Options All\n", "Options All", True),
    ("Options None\n", "Options All", False),
    ("IndexOptions FancyIndexing\n", "FancyIndexing", True),
    ("AllowOverride All\n", "AllowOverride All", True),
    ("AllowOverride FileInfo\n", "allows .htaccess overrides", True),
    ("AllowOverride None\n", "AllowOverride", False),
    ('<FilesMatch "^\\.ht">\n Require all denied\n</FilesMatch>\n',
     ".htaccess/.htpasswd", False),
    ("ServerName x\n", ".htaccess/.htpasswd", True),
    ('<FilesMatch "\\.(bak|sql|env)$">\n Require all denied\n</FilesMatch>\n',
     "Sensitive/backup", False),
    ("<Directory />\n Require all denied\n</Directory>\n",
     "deny-by-default", False),
    ("<Directory />\n Require all granted\n</Directory>\n",
     "<Directory /> grants", True),
    ("User root\n", "workers run as root", True),
    ("User www-data\n", "workers run as root", False),
    ("Group root\n", "group root", True),
    ("SuexecUserGroup root root\n", "runs scripts as root", True),
    ("DocumentRoot /etc\n", "Dangerous DocumentRoot", True),
    ("DocumentRoot /var/www/html\n", "Dangerous DocumentRoot", False),
    ("Alias /etc/ /etc/\n", "Alias exposes system path", True),
    ("ScriptAlias /cgi-bin/ /usr/lib/cgi-bin/\n", "ScriptAlias", True),
    ("ServerName x\n", "No HTTPS", True),
    ("SSLEngine On\nSSLCertificateFile /etc/ssl/x.crt\n", "No HTTPS", False),
    ("<VirtualHost *:443>\n SSLEngine Off\n</VirtualHost>\n",
     "SSLEngine Off inside", True),
    ("<VirtualHost *:80>\n DocumentRoot /var/www\n</VirtualHost>\n",
     "does not redirect to HTTPS", True),
    ("<VirtualHost *:80>\n Redirect permanent / https://example.com/\n"
     "</VirtualHost>\n", "does not redirect to HTTPS", False),
    ("Redirect /old http://example.com/old\n", "plain HTTP", True),
    ("SSLEngine On\nSSLProtocol all +SSLv3 +TLSv1\n",
     "obsolete SSL/TLS", True),
    ("SSLEngine On\nSSLProtocol -all +TLSv1.2 +TLSv1.3\n",
     "SSLProtocol", False),
    ("SSLEngine On\nSSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n",
     "obsolete SSL/TLS", False),
    ("SSLEngine On\nSSLCipherSuite RC4-SHA:NULL-SHA\n", "weak ciphers", True),
    ("SSLEngine On\nSSLCipherSuite HIGH:!aNULL:!RC4:!MD5\n",
     "weak ciphers", False),
    ("SSLEngine On\nSSLHonorCipherOrder On\n", "SSLHonorCipherOrder", False),
    ("SSLEngine On\nSSLCompression On\n", "SSLCompression On", True),
    ("SSLEngine On\nSSLSessionTickets On\n", "SSLSessionTickets On", True),
    ("SSLEngine On\nSSLInsecureRenegotiation On\n",
     "SSLInsecureRenegotiation", True),
    ("SSLEngine On\n", "no SSLCertificateFile", True),
    ("DocumentRoot /var/www/html\nSSLEngine On\n"
     "SSLCertificateKeyFile /var/www/html/key.pem\n",
     "private key inside", True),
    ("SSLEngine On\nSSLProxyEngine On\n", "without backend verification",
     True),
    ("SSLEngine On\nSSLOptions +ExportCertData\n", "ExportCertData", True),
    ('SSLEngine On\nHeader always set Strict-Transport-Security '
     '"max-age=31536000; includeSubDomains"\n', "HSTS", False),
    ('SSLEngine On\nHeader set Strict-Transport-Security "max-age=300"\n',
     "HSTS max-age below", True),
    ("SSLEngine On\n", "Missing HSTS", True),
    ('Header always set X-Content-Type-Options "nosniff"\n',
     "X-Content-Type-Options", False),
    ("ServerName x\n", "X-Content-Type-Options", True),
    ('Header always set X-Frame-Options "DENY"\n', "clickjacking", False),
    ('Header always set X-Frame-Options "ALLOWALL"\n',
     "Weak X-Frame-Options", True),
    ('Header always set Content-Security-Policy "default-src \'self\'"\n',
     "Content-Security-Policy", False),
    ('Header set Content-Security-Policy "default-src * \'unsafe-eval\'"\n',
     "unsafe-inline/unsafe-eval", True),
    ("ServerName x\n", "Missing Content-Security-Policy", True),
    ('Header always set Referrer-Policy "no-referrer"\n',
     "Referrer-Policy", False),
    ('Header always set Permissions-Policy "camera=()"\n',
     "Permissions-Policy", False),
    ('Header set X-XSS-Protection "1; mode=block"\n',
     "X-XSS-Protection enabled", True),
    ('Header set Access-Control-Allow-Origin "*"\n', "CORS", True),
    ('Header set Access-Control-Allow-Origin "*"\n'
     'Header set Access-Control-Allow-Credentials "true"\n',
     "WITH credentials", True),
    ('Header set Access-Control-Allow-Origin "https://example.com"\n',
     "CORS", False),
    ('Header set Set-Cookie "a=b; Path=/"\n', "Set-Cookie without", True),
    ('Header always edit Set-Cookie "(.*)" "$1; Secure; HttpOnly"\n',
     "Set-Cookie without", False),
    ("Timeout 600\n", "Timeout 600", True),
    ("Timeout 60\n", "is very long", False),
    ("KeepAliveTimeout 60\n", "KeepAliveTimeout", True),
    ("LimitRequestBody 0\n", "LimitRequestBody is unlimited", True),
    ("LimitRequestBody 1048576\n", "LimitRequestBody", False),
    ("LimitRequestFields 9999\n", "limitrequestfields", True),
    ("RequestReadTimeout header=0\n", "RequestReadTimeout disabled", True),
    ("<Location /server-status>\n SetHandler server-status\n"
     " Require all granted\n</Location>\n", "mod_status", True),
    ("<Location /server-status>\n SetHandler server-status\n"
     " Require ip 127.0.0.1\n</Location>\n", "mod_status", False),
    ("<Location /server-info>\n SetHandler server-info\n"
     " Require all granted\n</Location>\n", "mod_info /server-info", True),
    ("<Proxy *>\n Require all granted\n</Proxy>\n", "<Proxy> grants", True),
    ("ProxyRequests On\n", "open forward proxy", True),
    ("ProxyRequests Off\n", "ProxyRequests", False),
    ("ProxyVia On\n", "ProxyVia On", True),
    ("ProxyPass / http://127.0.0.1:8080/\n", "clear-text HTTP backend",
     True),
    ("Dav On\n", "WebDAV enabled", True),
    ("UserDir public_html\n", "UserDir enabled", True),
    ("UserDir disabled\n", "UserDir", False),
    ("LoadModule info_module /usr/lib/mod_info.so\n", "mod_info loaded",
     True),
    ("LoadModule headers_module /usr/lib/mod_headers.so\n",
     "mod_info loaded", False),
    ("AddHandler application/x-httpd-php .html\n",
     "non-PHP extensions", True),
    ("AddHandler application/x-httpd-php .php\n", "non-PHP extensions",
     False),
    ("php_admin_flag display_errors On\n", "display_errors On", True),
    ("php_admin_flag expose_php On\n", "expose_php On", True),
    ("php_admin_flag allow_url_include On\n", "allow_url_include", True),
    ("<VirtualHost *:80>\n<Directory /var/www>\n AuthType Basic\n"
     " Require valid-user\n</Directory>\n</VirtualHost>\n",
     "Basic auth without HTTPS", True),
    ("<Directory /var/www>\n AuthType Basic\n</Directory>\n",
     "no Require in the block", True),
    ("DocumentRoot /var/www/html\n<Directory /var/www/html>\n"
     " AuthType Basic\n AuthUserFile /var/www/html/.htpasswd\n"
     " Require valid-user\n</Directory>\n", "AuthUserFile inside", True),
    ("AuthLDAPURL ldap://ldap.example.com/\n", "clear-text ldap", True),
    ("Order allow,deny\nAllow from all\n", "Apache 2.2 access syntax", True),
    ("Satisfy Any\n", "Satisfy Any", True),
    ("SetEnv API_KEY=supersecretvalue\n", "hard-coded in config", True),
    ('DBDParams "host=db password=supersecret"\n', "DBDParams", True),
    ("ErrorLog /dev/null\n", "Logging sent to /dev/null", True),
    ("LogLevel debug\n", "LogLevel debug", True),
    ("LogLevel warn\n", "LogLevel", False),
    ("<LimitExcept GET POST>\n Require all denied\n</LimitExcept>\n",
     "HTTP methods not restricted", False),
    ("<LimitExcept GET POST>\n Require all granted\n</LimitExcept>\n",
     "does not deny", True),
    ("SecRuleEngine Off\n", "SecRuleEngine Off", True),
    ("SecRuleEngine DetectionOnly\n", "DetectionOnly", True),
    ("SecRuleEngine On\n", "ModSecurity", False),
    ("Protocols h2c http/1.1\n", "h2c", True),
    ("Protocols h2 http/1.1\n", "h2c", False),
]


@pytest.mark.parametrize("snippet,needle,present", CASES)
def test_checks(snippet, needle, present):
    assert has(audit(snippet), needle) is present


# ------------------------------------------------------------------ db/report
def test_db_roundtrip(tmp_path):
    path = str(tmp_path / "a.db")
    with dbmod.init_db(path) as c:
        aid = dbmod.save_audit(c, run_demo("mixed"))
        rows = dbmod.list_audits(c)
        got = dbmod.get_audit(c, aid)
    assert rows[0]["id"] == aid and rows[0]["score"] == 70
    assert got["findings"] and got["counts"]["high"] == 1
    assert got["config"]["document_roots"]


def test_db_missing_audit(tmp_path):
    with dbmod.init_db(str(tmp_path / "a.db")) as c:
        assert dbmod.get_audit(c, 999) is None


def test_markdown_report():
    md = to_markdown(run_demo("bad"))
    assert md.startswith("# Apache Config Security Audit")
    assert "BY: KADIM Mohamed" in md
    assert "fake-secret" not in md and "fake-password" not in md
    assert "No findings" in to_markdown(run_demo("good"))


# --------------------------------------------------------------------- flask
@pytest.fixture()
def client(tmp_path):
    from app import create_app
    app = create_app(str(tmp_path / "web.db"))
    app.config["TESTING"] = True
    return app.test_client()


def test_web_index(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"Apache Config Security Auditor" in r.data
    assert b"KADIM Mohamed" in r.data
    assert b"signature.svg" in r.data


def test_web_demo_and_report_and_markdown(client):
    r = client.post("/audit", data={"demo": "good"})
    assert r.status_code == 302
    page = client.get(r.headers["Location"])
    assert b"100/100" in page.data and b"No findings" in page.data
    md = client.get(r.headers["Location"] + ".md")
    assert md.status_code == 200 and b"KADIM Mohamed" in md.data


def test_web_paste_bad_config(client):
    r = client.post("/audit", data={"name": "Mine",
                                    "input": "ServerTokens Full\nUser root\n"})
    page = client.get(r.headers["Location"])
    assert b"Mine" in page.data and b"run as root" in page.data


def test_web_upload(client):
    data = {"name": "Upload",
            "file": (io.BytesIO(b"TraceEnable Extended\n"), "vhost.conf")}
    r = client.post("/audit", data=data, content_type="multipart/form-data")
    assert r.status_code == 302
    assert b"TraceEnable Extended" in client.get(r.headers["Location"]).data


def test_web_empty_input_400(client):
    r = client.post("/audit", data={"input": "  "})
    assert r.status_code == 400 and b"Could not audit" in r.data


def test_web_unknown_demo_and_audit_404(client):
    assert client.post("/audit", data={"demo": "nope"}).status_code == 404
    assert client.get("/audit/999").status_code == 404
    assert client.get("/audit/999.md").status_code == 404


# ----------------------------------------------------------------------- cli
def test_cli_demo_no_save(capsys):
    import cli
    assert cli.main(["--demo", "good", "--no-save"]) == 0
    assert "100/100 grade A" in capsys.readouterr().out


def test_cli_list_demos(capsys):
    import cli
    assert cli.main(["--list-demos"]) == 0
    assert capsys.readouterr().out.split() == ["bad", "good", "mixed"]


def test_cli_file_and_out(tmp_path, capsys):
    import cli
    conf = tmp_path / "httpd.conf"
    conf.write_text("ServerTokens Full\nUser root\n")
    out = tmp_path / "report.md"
    assert cli.main(["--file", str(conf), "--out", str(out),
                     "--no-save"]) == 0
    assert "run as root" in capsys.readouterr().out
    assert "KADIM Mohamed" in out.read_text()


def test_cli_no_args_shows_help(capsys):
    import cli
    assert cli.main([]) == 2


# --------------------------------------------------------------------- files
def test_signature_byte_identical():
    data = open(os.path.join(ROOT, "static", "signature.svg"), "rb").read()
    assert hashlib.md5(data).hexdigest() == \
        "919a9f9f64077422761ea734df3547b1"


def test_license_and_requirements():
    lic = open(os.path.join(ROOT, "LICENSE")).read()
    assert "MIT License" in lic and "Copyright (c) 2026 KADIM Mohamed" in lic
    assert open(os.path.join(ROOT, "requirements.txt")).read().strip() == "flask"
    assert "3131" in open(os.path.join(ROOT, "app.py")).read()
