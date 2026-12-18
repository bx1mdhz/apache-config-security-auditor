"""Offline Apache httpd configuration security auditor.

Audits Apache config text that you own (paste it, upload it, or point the
CLI at a file on your own server). It never contacts a server, never runs
``apachectl``/``httpd``, and needs no credentials: analysis is purely
local, on the text you provide, using only the Python standard library
(a tolerant line/section reader, not a full httpd parser). Secret-looking
values in evidence are redacted, and the raw config is never stored --
only a summary and the findings.
"""
import re
import shlex

SEVERITY_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|"
    r"auth[_-]?token|private[_-]?key|authorization)\b\s*[:=]?\s*\S+")
URL_CRED_RE = re.compile(r"(https?://)[^/@\s]+@")


def redact(text):
    """Redact anything that looks like a real secret value from evidence."""
    if not text:
        return ""
    out = SECRET_RE.sub(lambda m: m.group(1) + "=[REDACTED]", str(text))
    out = URL_CRED_RE.sub(r"\1[REDACTED]@", out)
    out = re.sub(r"(?i)(DBDParams\s+.*?\bpass(?:word)?=)[^\s\"]+",
                 r"\1[REDACTED]", out)
    out = re.sub(r"(?i)(AuthLDAPBindPassword\s+)\S+", r"\1[REDACTED]", out)
    return " ".join(out.split())[:220]


def grade_for(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


# --------------------------------------------------------------------- parser
def _strip_comment(line):
    """Remove a # comment outside single/double quotes."""
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote and line[i - 1:i] != "\\":
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#":
            return line[:i]
    return line


def _tokens(text):
    try:
        return shlex.split(text, posix=True)
    except ValueError:
        return text.replace('"', " ").replace("'", " ").split()


SECTION_OPEN = re.compile(r"^<\s*([A-Za-z][\w-]*)\s*(.*?)>$")
SECTION_CLOSE = re.compile(r"^</\s*([A-Za-z][\w-]*)\s*>$")


def parse_config(text):
    """Parse directives + <Section> blocks. Returns dict with summary."""
    raw_lines = (text or "").splitlines()
    # Join backslash continuations, keeping the first line number.
    logical = []
    buf, start = None, 0
    for i, raw in enumerate(raw_lines, 1):
        line = _strip_comment(raw).rstrip()
        if buf is None:
            buf, start = line, i
        else:
            buf += " " + line.strip()
        if buf.rstrip().endswith("\\"):
            buf = buf.rstrip()[:-1]
            continue
        logical.append((start, buf.strip()))
        buf = None
    if buf is not None:
        logical.append((start, buf.strip()))

    directives, sections, stack = [], [], []
    unbalanced = False
    for lineno, line in logical:
        if not line:
            continue
        m = SECTION_CLOSE.match(line)
        if m:
            name = m.group(1).lower()
            for j in range(len(stack) - 1, -1, -1):
                if stack[j]["type"] == name:
                    del stack[j:]
                    break
            else:
                unbalanced = True
            continue
        m = SECTION_OPEN.match(line)
        if m:
            sec = {"type": m.group(1).lower(), "arg": m.group(2).strip(),
                   "line": lineno, "raw": line, "directives": []}
            sections.append(sec)
            stack.append(sec)
            continue
        parts = line.split(None, 1)
        name = parts[0].lower()
        rest = parts[1].strip() if len(parts) > 1 else ""
        d = {"name": name, "args": _tokens(rest), "value": rest,
             "line": lineno, "raw": line,
             "section": stack[-1] if stack else None,
             "section_path": tuple((s["type"], s["arg"]) for s in stack)}
        directives.append(d)
        if stack:
            stack[-1]["directives"].append(d)
    if stack:
        unbalanced = True

    def vals(name):
        return [d["value"].strip().strip('"') for d in directives
                if d["name"] == name]

    modules = sorted({d["args"][0] for d in directives
                      if d["name"] == "loadmodule" and d["args"]})
    summary = {
        "directive_count": len(directives),
        "section_count": len(sections),
        "virtual_hosts": [s["arg"] for s in sections
                          if s["type"] == "virtualhost"],
        "document_roots": vals("documentroot"),
        "listen": vals("listen"),
        "server_names": vals("servername"),
        "modules_loaded": modules,
        "ssl_enabled": any(v.lower() == "on" for v in vals("sslengine")),
        "unbalanced_sections": unbalanced,
    }
    return {"directives": directives, "sections": sections,
            "unbalanced": unbalanced, "summary": summary}


def directives_named(parsed, name):
    return [d for d in parsed["directives"] if d["name"] == name.lower()]


def last_value(parsed, name, default=None):
    ds = directives_named(parsed, name)
    return ds[-1]["value"].strip().strip('"') if ds else default


def sections_of(parsed, *types):
    return [s for s in parsed["sections"] if s["type"] in types]


def _sec_directives(sec, name):
    return [d for d in sec["directives"] if d["name"] == name.lower()]


def _denied(sec):
    for d in sec["directives"]:
        v = d["value"].lower()
        if d["name"] == "require" and ("all denied" in v or
                                       v.startswith("ip 127") or
                                       v.startswith("local")):
            return True
        if d["name"] == "deny" and "from all" in v:
            return True
    return False


def _granted_all(sec):
    for d in sec["directives"]:
        v = d["value"].lower()
        if d["name"] == "require" and "all granted" in v:
            return d
        if d["name"] == "allow" and "from all" in v:
            return d
    return None


def _evidence(d):
    if d is None:
        return ""
    return redact(f"line {d['line']}: {d['raw']}")


def _sec_evidence(sec):
    return redact(f"line {sec['line']}: {sec['raw']}")


def audit_text(text, name="My Apache config"):
    """Audit Apache config text. Returns score/grade/findings/config."""
    if not text or not text.strip():
        raise ValueError("empty Apache config text")
    parsed = parse_config(text)
    cfg = parsed["summary"]
    findings, seen = [], set()

    def add(severity, title, detail, fix, evidence=""):
        key = (title, evidence)
        if key in seen:
            return
        seen.add(key)
        findings.append({"severity": severity, "title": title,
                         "detail": detail, "fix": fix,
                         "evidence": redact(evidence)})

    def get(n):
        return directives_named(parsed, n)

    def last(n):
        ds = get(n)
        return ds[-1] if ds else None

    def val(n):
        d = last(n)
        return d["value"].strip().strip('"') if d else None

    def on_off(n):
        v = val(n)
        return v.lower() if v is not None else None

    if parsed["unbalanced"]:
        add("medium", "Unbalanced <Section> tags",
            "A section is opened but never closed (or closed without "
            "opening); httpd may refuse to start or apply directives in "
            "the wrong scope.",
            "Match every <Directory>/<VirtualHost>/<Location> with its "
            "closing tag and run `apachectl configtest` on your server.")

    # ------------------------------------------------------ info disclosure
    d = last("servertokens")
    v = (val("servertokens") or "").lower()
    if d is None:
        add("medium", "ServerTokens not set (defaults to Full)",
            "Without ServerTokens, Apache advertises its version and OS "
            "in the Server header and error pages.",
            "Add `ServerTokens Prod` so only `Server: Apache` is sent.")
    elif v in ("full", "os"):
        add("high", f"ServerTokens {val('servertokens')} leaks version/OS",
            "The Server header reveals the exact Apache version (and OS), "
            "helping attackers pick matching exploits.",
            "Set `ServerTokens Prod`.", _evidence(d))
    elif v in ("major", "minor", "minimal"):
        add("low", f"ServerTokens {val('servertokens')} still leaks version",
            "Part of the Apache version is still advertised.",
            "Set `ServerTokens Prod`.", _evidence(d))
    elif v != "prod":
        add("low", "Unusual ServerTokens value",
            "Only `Prod` hides the version completely.",
            "Set `ServerTokens Prod`.", _evidence(d))

    d = last("serversignature")
    if d is None:
        add("medium", "ServerSignature not set (defaults to On)",
            "Apache-generated pages (errors, listings) get a footer with "
            "the server version and hostname.",
            "Add `ServerSignature Off`.")
    elif on_off("serversignature") != "off":
        add("medium", "ServerSignature is On",
            "Apache-generated pages reveal version/hostname in a footer.",
            "Set `ServerSignature Off`.", _evidence(d))

    d = last("traceenable")
    if d is None:
        add("medium", "TraceEnable not set (TRACE method may be enabled)",
            "HTTP TRACE can be abused for cross-site tracing (XST) to "
            "steal headers/cookies.",
            "Add `TraceEnable Off`.")
    elif on_off("traceenable") == "extended":
        add("critical", "TraceEnable Extended reflects request bodies",
            "TRACE with Extended echoes the request body, a serious "
            "information-disclosure risk.",
            "Set `TraceEnable Off`.", _evidence(d))
    elif on_off("traceenable") != "off":
        add("high", "TraceEnable is On",
            "HTTP TRACE can be abused for cross-site tracing (XST).",
            "Set `TraceEnable Off`.", _evidence(d))

    d = last("fileetag")
    if d is None:
        add("low", "FileETag not set (inode may leak in ETags)",
            "Default ETags can include the file inode, leaking filesystem "
            "details.",
            "Add `FileETag None` (or at least `FileETag MTime Size`).")
    elif "inode" in d["value"].lower() or d["value"].strip().lower() == "all":
        add("medium", "FileETag includes inode",
            "ETags containing the inode leak filesystem details.",
            "Set `FileETag None`.", _evidence(d))

    if on_off("hostnamelookups") == "on":
        add("low", "HostnameLookups On",
            "Reverse DNS lookups slow the server and can be spoofed in logs.",
            "Set `HostnameLookups Off` and resolve logs offline.",
            _evidence(last("hostnamelookups")))
    if on_off("usecanonicalname") == "on":
        add("low", "UseCanonicalName On",
            "Self-referential URLs use the configured ServerName/port, "
            "which can leak internal names behind proxies.",
            "Set `UseCanonicalName Off` unless you need canonical redirects.",
            _evidence(last("usecanonicalname")))
    if on_off("directoryslash") == "off":
        add("medium", "DirectorySlash Off",
            "Without the trailing-slash redirect, directory contents and "
            "relative links can be exposed/misresolved.",
            "Set `DirectorySlash On` (the default).",
            _evidence(last("directoryslash")))

    # ------------------------------------------------------------ Options
    option_dirs = get("options")
    if not option_dirs:
        add("low", "No Options directive (directory listing may be on)",
            "Distro defaults may enable Indexes/FollowSymLinks; set "
            "Options explicitly for the document root.",
            "Add e.g. `Options -Indexes -FollowSymLinks -ExecCGI "
            "-Includes -MultiViews` in your <Directory> block.")
    opt_rules = [
        ("indexes", "high", "Directory listing enabled (Options Indexes)",
         "Visitors can browse directory contents and find backup/config "
         "files.", "Use `Options -Indexes` (and keep mod_autoindex off)."),
        ("execcgi", "medium", "CGI execution enabled (Options ExecCGI)",
         "CGI scripts in web directories run as the web user; a planted "
         "script becomes code execution.",
         "Use `Options -ExecCGI` unless you really run CGI."),
        ("includes", "medium", "Server-side includes enabled (Options Includes)",
         "SSI can execute commands/includes from web files.",
         "Use `Options -Includes` (or IncludesNOEXEC) unless needed."),
        ("followsymlinks", "low", "Options FollowSymLinks",
         "Symlinks can point outside the document root and expose files.",
         "Use `Options -FollowSymLinks` or SymLinksIfOwnerMatch."),
        ("multiviews", "low", "Options MultiViews enabled",
         "Content negotiation can expose files by guessing extensions.",
         "Use `Options -MultiViews` unless needed."),
    ]
    for d in option_dirs:
        toks = [t.lower() for t in d["args"]]
        if "all" in toks or "+all" in toks:
            add("high", "Options All enables everything",
                "Options All turns on Indexes, FollowSymLinks, ExecCGI, "
                "Includes and MultiViews together.",
                "List only what you need, e.g. `Options -Indexes "
                "-FollowSymLinks`.", _evidence(d))
        for opt, sev, title, detail, fix in opt_rules:
            if opt in toks or "+" + opt in toks:
                add(sev, title, detail, fix, _evidence(d))
    for d in get("indexoptions"):
        if "fancyindexing" in d["value"].lower():
            add("low", "IndexOptions FancyIndexing",
                "Fancy directory listings reveal sizes/dates/descriptions.",
                "Disable Indexes instead of styling the listing.",
                _evidence(d))

    # ------------------------------------------------- AllowOverride/.htaccess
    ao = get("allowoverride")
    if not ao:
        add("low", "AllowOverride not set",
            "If .htaccess files are honoured, anyone who can write one "
            "can change security settings per directory.",
            "Set `AllowOverride None` and put settings in the main config.")
    for d in ao:
        v = d["value"].strip().lower()
        if v == "all":
            add("high", "AllowOverride All (.htaccess can override everything)",
                "A planted .htaccess can enable CGI, listing, handlers and "
                "bypass access control.",
                "Set `AllowOverride None`, or the minimum (e.g. FileInfo).",
                _evidence(d))
        elif v != "none":
            add("medium", f"AllowOverride {d['value']} allows .htaccess overrides",
                ".htaccess files can still change behaviour per directory.",
                "Prefer `AllowOverride None`; otherwise allow the minimum.",
                _evidence(d))

    def protected(patterns, types=("files", "filesmatch", "directory",
                                     "location", "locationmatch")):
        for sec in sections_of(parsed, *types):
            arg = sec["arg"].lower()
            if any(p in arg for p in patterns) and _denied(sec):
                return sec
        return None

    if not protected([r"\.ht", ".ht"]):
        add("high", ".htaccess/.htpasswd files not explicitly denied",
            "Without a <FilesMatch \"^\\.ht\"> deny rule, .htaccess and "
            ".htpasswd (password hashes) may be downloadable.",
            "Add `<FilesMatch \"^\\.ht\"> Require all denied </FilesMatch>`.")
    if not protected([".git", ".env", "bak", "sql", "swp", "~", "old",
                      "ini", "log"]):
        add("medium", "Sensitive/backup files not explicitly denied",
            "Editor backups, .env, .git, SQL dumps and logs left in the "
            "web root are a classic source/secret leak.",
            "Deny them, e.g. `<FilesMatch \"(^\\.|~$|\\.(bak|old|swp|sql|"
            "env|log|ini|zip|tar|gz)$)\"> Require all denied </FilesMatch>`, "
            "and never deploy such files.")

    root_dirs = [s for s in sections_of(parsed, "directory")
                 if s["arg"].strip().strip('"') in ("/",)]
    if not root_dirs or not any(_denied(s) for s in root_dirs):
        add("medium", "No <Directory /> deny-by-default block",
            "Without denying the filesystem root first, a stray Alias or "
            "misconfiguration can expose the whole filesystem.",
            "Add `<Directory /> Options None, AllowOverride None, "
            "Require all denied </Directory>`, then grant only your "
            "document root.")
    for sec in root_dirs:
        g = _granted_all(sec)
        if g:
            add("critical", "<Directory /> grants access to everyone",
                "The entire filesystem is web-accessible in principle.",
                "Set `Require all denied` for <Directory /> and grant only "
                "the document root.", _evidence(g))

    # ------------------------------------------------------------- run user
    d = last("user")
    if d is None:
        add("low", "User directive not set",
            "Confirm httpd worker processes do not run as root; set the "
            "unprivileged user explicitly.",
            "Add e.g. `User www-data` (Debian/Ubuntu) or `User apache`.")
    elif val("user").lower() in ("root", "#0", "0"):
        add("critical", "Apache workers run as root (User root)",
            "Any web-app compromise becomes full root compromise.",
            "Run workers as an unprivileged user, e.g. `User www-data`.",
            _evidence(d))
    d = last("group")
    if d is not None and val("group").lower() in ("root", "#0", "0"):
        add("high", "Apache workers run as group root",
            "Group root widens what a compromised worker can read/write.",
            "Use an unprivileged group, e.g. `Group www-data`.",
            _evidence(d))
    for _directive in ("suexecusergroup", "assignuserid"):
        for d in get(_directive):
            if "root" in d["value"].lower().split():
                add("high", f"{_directive} runs scripts as root",
                    "CGI/PHP scripts would execute with root privileges.",
                    "Run scripts as the site's unprivileged user.",
                    _evidence(d))

    # --------------------------------------------------------- document root
    docroots = cfg["document_roots"]
    if not docroots:
        add("low", "No DocumentRoot found",
            "Without an explicit DocumentRoot the distro default is used; "
            "make sure it is the directory you intend to publish.",
            "Set `DocumentRoot /var/www/html` (or your site path).")
    for dr in docroots:
        clean = dr.strip().strip('"').rstrip("/") or "/"
        if clean in ("/", "/etc", "/usr", "/var", "/home", "/root",
                     "/var/log", "/etc/apache2", "/etc/httpd"):
            add("critical", f"Dangerous DocumentRoot {clean}",
                "Publishing a system directory exposes config, logs and "
                "credentials.",
                "Point DocumentRoot at a dedicated web directory only.")
        elif not any(s["arg"].strip().strip('"').rstrip("/") == clean
                     for s in sections_of(parsed, "directory")):
            add("low", f"No <Directory> block for DocumentRoot {clean}",
                "Options/AllowOverride/access for the published directory "
                "are left to defaults.",
                f"Add a <Directory {clean}> block with -Indexes, "
                "AllowOverride None and Require all granted.")
    for d in get("alias") + get("aliasmatch"):
        target = d["args"][-1] if d["args"] else ""
        if re.match(r"^/(etc|usr|var/log|root|home)(/|$)", target):
            add("high", f"Alias exposes system path {target}",
                "Aliasing system directories makes them web-accessible.",
                "Remove the Alias or point it at a dedicated public dir.",
                _evidence(d))
    if get("scriptalias"):
        add("medium", "ScriptAlias (CGI directory) configured",
            "Everything in the CGI directory is executable by the web user.",
            "Remove ScriptAlias unless you run CGI; restrict it if you do.",
            _evidence(get("scriptalias")[0]))

    # ------------------------------------------------------------------ TLS
    ssl_on = cfg["ssl_enabled"]
    listen_vals = " ".join(cfg["listen"])
    vhosts = cfg["virtual_hosts"]
    has_443 = "443" in listen_vals or any("443" in v for v in vhosts)
    has_80 = bool(re.search(r"(^|\s|\*:)80(\s|$)", listen_vals)) or \
        any(re.search(r":80(\s|>|$)", v) for v in vhosts)
    if not ssl_on and not has_443:
        add("medium", "No HTTPS (SSLEngine/443) configured",
            "Traffic, logins and cookies travel in clear text.",
            "Enable mod_ssl with a valid certificate, listen on 443 and "
            "redirect HTTP to HTTPS.")
    for sec in sections_of(parsed, "virtualhost"):
        if "443" in sec["arg"]:
            eng = _sec_directives(sec, "sslengine")
            if eng and eng[-1]["value"].lower() == "off":
                add("high", "SSLEngine Off inside a :443 VirtualHost",
                    "Port 443 without TLS serves plain HTTP on the HTTPS "
                    "port (or fails confusingly).",
                    "Set `SSLEngine On` in the 443 virtual host.",
                    _evidence(eng[-1]))
        if re.search(r":80(\s|$)", sec["arg"]):
            body = " ".join(x["raw"] for x in sec["directives"]).lower()
            if not re.search(r"(redirect|rewriterule).{0,80}https://", body):
                add("medium", "HTTP VirtualHost does not redirect to HTTPS",
                    "Visitors on plain HTTP stay unencrypted.",
                    "In the :80 host add `Redirect permanent / "
                    "https://your-host/` (or a RewriteRule to https).",
                    _sec_evidence(sec))
    for d in get("redirect") + get("rewriterule"):
        if re.search(r"\bhttp://", d["value"]) and "https" not in d["value"]:
            add("medium", "Redirect/Rewrite sends users to plain HTTP",
                "Downgrading to HTTP exposes the session.",
                "Redirect to https:// instead.", _evidence(d))

    if ssl_on or has_443:
        d = last("sslprotocol")
        if d is None:
            add("medium", "SSLProtocol not set (old TLS may be enabled)",
                "Distro defaults may still allow TLS 1.0/1.1 or worse.",
                "Add `SSLProtocol -all +TLSv1.2 +TLSv1.3`.")
        else:
            toks = [t.lower() for t in d["args"]]
            joined = " ".join(toks)
            weak = [t for t in toks if t in ("+sslv2", "+sslv3", "sslv2",
                    "sslv3", "+tlsv1", "tlsv1", "+tlsv1.1", "tlsv1.1")]
            if weak:
                add("high", "SSLProtocol enables obsolete SSL/TLS versions",
                    "SSLv2/SSLv3/TLS 1.0/TLS 1.1 are broken or deprecated "
                    "(POODLE, BEAST, PCI-DSS failures).",
                    "Use `SSLProtocol -all +TLSv1.2 +TLSv1.3`.",
                    _evidence(d))
            elif any(t in ("all", "+all") for t in toks) and not all(
                    x in joined for x in ("-sslv3", "-tlsv1")):
                add("high", "SSLProtocol all without disabling old versions",
                    "`all` re-enables obsolete protocol versions unless "
                    "each is explicitly disabled.",
                    "Use `SSLProtocol -all +TLSv1.2 +TLSv1.3`.",
                    _evidence(d))
            elif "+tlsv1.2" not in joined and "tlsv1.2" not in joined:
                add("low", "SSLProtocol does not mention TLS 1.2+",
                    "Confirm TLS 1.2 and 1.3 are the only enabled versions.",
                    "Use `SSLProtocol -all +TLSv1.2 +TLSv1.3`.",
                    _evidence(d))
        d = last("sslciphersuite")
        if d is None:
            add("low", "SSLCipherSuite not set",
                "Default cipher order may include weak/legacy ciphers.",
                "Set a strong suite, e.g. Mozilla intermediate: "
                "`SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:...`")
        elif re.search(r"(?i)\b(RC4|DES|3DES|EXPORT|NULL|MD5|aNULL|eNULL|"
                       r"LOW|ADH|AECDH)\b", d["value"]) and \
                not re.search(r"(?i)!(RC4|DES|MD5|aNULL|eNULL|EXPORT|LOW)",
                              d["value"]):
            add("high", "SSLCipherSuite includes weak ciphers",
                "RC4/DES/3DES/EXPORT/NULL/MD5/anonymous ciphers are "
                "breakable or unauthenticated.",
                "Use ECDHE+AEAD ciphers only (Mozilla intermediate/modern).",
                _evidence(d))
        if on_off("sslhonorcipherorder") != "on":
            add("low", "SSLHonorCipherOrder not On",
                "Clients could pick the weakest mutually supported cipher.",
                "Add `SSLHonorCipherOrder On`.",
                _evidence(last("sslhonorcipherorder")))
        d = last("sslcompression")
        if d is not None and on_off("sslcompression") == "on":
            add("high", "SSLCompression On (CRIME attack)",
                "TLS compression leaks secrets via chosen-plaintext (CRIME).",
                "Set `SSLCompression Off`.", _evidence(d))
        elif d is None:
            add("low", "SSLCompression not explicitly Off",
                "Make sure TLS compression (CRIME) is disabled.",
                "Add `SSLCompression Off`.")
        if on_off("sslsessiontickets") == "on":
            add("low", "SSLSessionTickets On",
                "Session tickets weaken forward secrecy if ticket keys leak.",
                "Set `SSLSessionTickets Off`.",
                _evidence(last("sslsessiontickets")))
        elif last("sslsessiontickets") is None:
            add("low", "SSLSessionTickets not explicitly Off",
                "Session tickets weaken forward secrecy if keys leak.",
                "Add `SSLSessionTickets Off`.")
        if on_off("sslinsecurerenegotiation") == "on":
            add("high", "SSLInsecureRenegotiation On",
                "Allows the old, vulnerable TLS renegotiation.",
                "Remove it / set `SSLInsecureRenegotiation Off`.",
                _evidence(last("sslinsecurerenegotiation")))
        if ssl_on and not get("sslcertificatefile"):
            add("high", "SSLEngine On but no SSLCertificateFile",
                "HTTPS cannot present a valid certificate.",
                "Set SSLCertificateFile to your full-chain certificate.")
        for d in get("sslcertificatekeyfile"):
            p = d["value"].strip().strip('"')
            if any(p.startswith(dr.strip().strip('"').rstrip("/") + "/")
                   for dr in docroots if dr.strip()):
                add("critical", "TLS private key inside the DocumentRoot",
                    "The private key may be downloadable over the web.",
                    "Store keys outside the web root, root-owned, mode 600.",
                    _evidence(d))
        if on_off("sslstrictsnivhostcheck") != "on":
            add("low", "SSLStrictSNIVHostCheck not On",
                "Clients without SNI may reach the wrong virtual host.",
                "Add `SSLStrictSNIVHostCheck On`.",
                _evidence(last("sslstrictsnivhostcheck")))
        if on_off("sslproxyengine") == "on" and \
                on_off("sslproxyverify") in (None, "none"):
            add("high", "SSLProxyEngine On without backend verification",
                "Proxied HTTPS backends are not authenticated (MITM risk).",
                "Set `SSLProxyVerify require` with a CA file.",
                _evidence(last("sslproxyengine")))
        for d in get("ssloptions"):
            if "exportcertdata" in d["value"].lower():
                add("medium", "SSLOptions +ExportCertData",
                    "Exports full client certificates to CGI/PHP environment.",
                    "Remove +ExportCertData unless an app needs it.",
                    _evidence(d))

    # --------------------------------------------------------------- headers
    headers = {}
    for d in get("header"):
        toks = d["args"]
        if not toks:
            continue
        always = toks[0].lower() == "always"
        rest = toks[1:] if always else toks
        if len(rest) >= 2:
            action, hname = rest[0].lower(), rest[1].lower()
            hval = " ".join(rest[2:])
            headers.setdefault(hname, []).append(
                {"action": action, "value": hval, "always": always, "d": d})

    def header_val(hname):
        for h in headers.get(hname, []):
            if h["action"] in ("set", "append", "add", "edit", "merge"):
                return h
        return None

    h = header_val("strict-transport-security")
    if ssl_on or has_443:
        if h is None:
            add("medium", "Missing HSTS header (Strict-Transport-Security)",
                "Browsers may still try plain HTTP first (downgrade/MITM).",
                "Add `Header always set Strict-Transport-Security "
                "\"max-age=31536000; includeSubDomains\"`.")
        else:
            m = re.search(r"max-age=(\d+)", h["value"])
            if not m or int(m.group(1)) < 31536000:
                add("low", "HSTS max-age below one year",
                    "Short HSTS gives weak downgrade protection.",
                    "Use max-age=31536000 or more.", _evidence(h["d"]))
            if "includesubdomains" not in h["value"].lower():
                add("low", "HSTS without includeSubDomains",
                    "Subdomains are not covered by HSTS.",
                    "Add includeSubDomains once all subdomains use HTTPS.",
                    _evidence(h["d"]))
            if not h["always"]:
                add("low", "HSTS set without `always`",
                    "Error responses may miss the HSTS header.",
                    "Use `Header always set Strict-Transport-Security ...`.",
                    _evidence(h["d"]))
    h = header_val("x-content-type-options")
    if h is None or "nosniff" not in h["value"].lower():
        add("low", "Missing X-Content-Type-Options: nosniff",
            "Browsers may MIME-sniff uploads into executable content.",
            "Add `Header always set X-Content-Type-Options \"nosniff\"`.",
            _evidence(h["d"]) if h else "")
    csp = header_val("content-security-policy")
    xfo = header_val("x-frame-options")
    if xfo is None and not (csp and "frame-ancestors" in csp["value"]):
        add("low", "Missing clickjacking protection (X-Frame-Options/CSP)",
            "The site can be framed by attackers (clickjacking).",
            "Add `Header always set X-Frame-Options \"SAMEORIGIN\"` or a "
            "CSP frame-ancestors directive.")
    elif xfo and xfo["value"].strip().strip('"').upper() not in (
            "DENY", "SAMEORIGIN"):
        add("low", "Weak X-Frame-Options value",
            "Only DENY or SAMEORIGIN reliably stop framing.",
            "Set X-Frame-Options to DENY or SAMEORIGIN.",
            _evidence(xfo["d"]))
    if csp is None:
        add("medium", "Missing Content-Security-Policy header",
            "No CSP means injected scripts run with full page privileges "
            "(XSS impact is maximal).",
            "Add a CSP, starting e.g. `default-src 'self'` and tighten.")
    else:
        v = csp["value"].lower()
        if "unsafe-inline" in v or "unsafe-eval" in v:
            add("medium", "CSP allows unsafe-inline/unsafe-eval",
                "Inline/eval scripts defeat most XSS protection of CSP.",
                "Remove 'unsafe-inline'/'unsafe-eval'; use nonces/hashes.",
                _evidence(csp["d"]))
        if "default-src" not in v and "script-src" not in v:
            add("low", "CSP has no default-src/script-src",
                "The policy does not restrict script sources.",
                "Add default-src 'self' (and script-src as needed).",
                _evidence(csp["d"]))
    if header_val("referrer-policy") is None:
        add("low", "Missing Referrer-Policy header",
            "Full URLs (with tokens) may leak to third parties.",
            "Add `Header always set Referrer-Policy "
            "\"strict-origin-when-cross-origin\"`.")
    if header_val("permissions-policy") is None:
        add("low", "Missing Permissions-Policy header",
            "Browser features (camera, mic, geolocation) are not restricted.",
            "Add e.g. `Header always set Permissions-Policy "
            "\"geolocation=(), microphone=(), camera=()\"`.")
    h = header_val("x-xss-protection")
    if h is not None and h["value"].strip().strip('"').startswith("1"):
        add("low", "X-XSS-Protection enabled (deprecated)",
            "The old XSS auditor can introduce vulnerabilities; modern "
            "guidance is `0` plus a CSP.",
            "Set `Header always set X-XSS-Protection \"0\"`.",
            _evidence(h["d"]))
    h = header_val("access-control-allow-origin")
    if h is not None and h["value"].strip().strip('"') == "*":
        cred = header_val("access-control-allow-credentials")
        if cred and "true" in cred["value"].lower():
            add("critical", "CORS allows any origin WITH credentials",
                "Any website can read authenticated responses.",
                "Allow only specific trusted origins with credentials.",
                _evidence(h["d"]))
        else:
            add("medium", "CORS Access-Control-Allow-Origin: *",
                "Any website can read these responses cross-origin.",
                "Restrict to the origins that actually need access.",
                _evidence(h["d"]))
    for hname in ("set-cookie",):
        for h in headers.get(hname, []):
            v = h["value"].lower()
            if h["action"] in ("set", "add", "append") and not all(
                    f in v for f in ("secure", "httponly")):
                add("medium", "Set-Cookie without Secure/HttpOnly flags",
                    "Cookies without Secure leak over HTTP; without "
                    "HttpOnly they are readable by JavaScript (XSS theft).",
                    "Add `Secure; HttpOnly; SameSite=Lax` to cookies.",
                    _evidence(h["d"]))

    # ----------------------------------------------------- limits / timeouts
    def num(name):
        d = last(name)
        if d is None:
            return None, None
        m = re.search(r"-?\d+", d["value"])
        return (int(m.group()) if m else None), d

    n, d = num("timeout")
    if d is None:
        add("low", "Timeout not set",
            "Long timeouts tie up workers (slowloris/DoS).",
            "Add `Timeout 60` (or lower for your app).")
    elif n is not None and (n == 0 or n > 120):
        add("medium", f"Timeout {n} is very long",
            "Slow clients can hold workers for a long time (DoS).",
            "Set `Timeout 60` or lower.", _evidence(d))
    n, d = num("keepalivetimeout")
    if n is not None and n > 15:
        add("low", f"KeepAliveTimeout {n} is long",
            "Idle keep-alive connections hold workers.",
            "Set `KeepAliveTimeout 5`.", _evidence(d))
    n, d = num("limitrequestbody")
    if d is None:
        add("low", "LimitRequestBody not set (unlimited upload size)",
            "Huge request bodies can exhaust disk/memory.",
            "Add e.g. `LimitRequestBody 10485760` (10 MB) as fits your app.")
    elif n is not None and (n == 0 or n > 104857600):
        add("medium", "LimitRequestBody is unlimited/huge",
            "Huge request bodies can exhaust disk/memory.",
            "Cap it to what your app needs, e.g. 10485760 (10 MB).",
            _evidence(d))
    limit_missing = [x for x in ("limitrequestfields", "limitrequestfieldsize",
                                 "limitrequestline") if last(x) is None]
    if len(limit_missing) == 3:
        add("low", "LimitRequestFields/FieldSize/Line not set",
            "Oversized headers are a memory-exhaustion vector; set "
            "explicit limits.",
            "Add `LimitRequestFields 100`, `LimitRequestFieldSize 8190`, "
            "`LimitRequestLine 8190`.")
    for _limit_name, cap in (("limitrequestfields", 200),
                      ("limitrequestfieldsize", 16384),
                      ("limitrequestline", 16384)):
        n, d = num(_limit_name)
        if n is not None and (n == 0 or n > cap):
            add("medium", f"{_limit_name} value {n} is excessive",
                "Oversized request lines/headers enable memory exhaustion.",
                f"Cap {_limit_name} (e.g. {8190 if 'size' in _limit_name or 'line' in _limit_name else 100}).",
                _evidence(d))
    if last("requestreadtimeout") is None:
        add("low", "RequestReadTimeout not set (slowloris)",
            "mod_reqtimeout limits how long clients may take to send "
            "headers/body.",
            "Add e.g. `RequestReadTimeout header=20-40,MinRate=500 "
            "body=20,MinRate=500`.")
    else:
        d = last("requestreadtimeout")
        if re.search(r"(header|body)=0(\D|$)", d["value"]):
            add("medium", "RequestReadTimeout disabled (0)",
                "Clients may drip requests forever (slowloris).",
                "Set finite header/body timeouts with MinRate.",
                _evidence(d))

    # ---------------------------------------------- status/info/proxy/dav/cgi
    for sec in sections_of(parsed, "location", "locationmatch",
                           "directory", "files", "filesmatch"):
        handlers = " ".join(x["value"].lower()
                            for x in _sec_directives(sec, "sethandler"))
        arg = sec["arg"].lower()
        g = _granted_all(sec)
        if ("server-status" in handlers or "server-status" in arg) and g:
            add("critical", "mod_status /server-status open to everyone",
                "Server status leaks requests, IPs, URLs and uptime to "
                "anyone.",
                "Restrict it: `Require ip 127.0.0.1` (or remove it).",
                _sec_evidence(sec))
        if ("server-info" in handlers or "server-info" in arg) and g:
            add("critical", "mod_info /server-info open to everyone",
                "Server info dumps the full configuration and modules.",
                "Remove mod_info in production, or restrict to localhost.",
                _sec_evidence(sec))
        if sec["type"] in ("proxy", "proxymatch") and g:
            add("critical", "<Proxy> grants access to everyone",
                "An open proxy can be abused to relay traffic/attacks.",
                "Restrict <Proxy> with Require ip / valid-user.",
                _sec_evidence(sec))
    for sec in sections_of(parsed, "proxy", "proxymatch"):
        g = _granted_all(sec)
        if g:
            add("critical", "<Proxy> grants access to everyone",
                "An open proxy can be abused to relay traffic/attacks.",
                "Restrict <Proxy> with Require ip / valid-user.",
                _sec_evidence(sec))
    if on_off("proxyrequests") == "on":
        add("critical", "ProxyRequests On (open forward proxy)",
            "Anyone can use your server as an open proxy.",
            "Set `ProxyRequests Off` (reverse proxying still works).",
            _evidence(last("proxyrequests")))
    if on_off("proxyvia") == "on":
        add("low", "ProxyVia On",
            "Via headers reveal internal proxy/host details.",
            "Set `ProxyVia Off`.", _evidence(last("proxyvia")))
    for d in get("proxypass"):
        if re.search(r"\bhttp://", d["value"]) and \
                "unix:" not in d["value"]:
            add("low", "ProxyPass to a clear-text HTTP backend",
                "Backend traffic (with headers/cookies) is unencrypted; "
                "fine only on localhost/trusted networks.",
                "Use https:// or a unix socket, or confirm it stays local.",
                _evidence(d))
    for d in get("dav"):
        if d["value"].strip().lower() == "on":
            add("high", "WebDAV enabled (Dav On)",
                "WebDAV allows file upload/modification if auth is weak.",
                "Disable Dav unless needed; then require strong auth.",
                _evidence(d))
    d = last("userdir")
    if d is None:
        add("low", "UserDir not explicitly disabled",
            "mod_userdir may publish ~/public_html for every account.",
            "Add `UserDir disabled` unless you use it.")
    elif val("userdir").lower() != "disabled":
        add("medium", "UserDir enabled (~/public_html published)",
            "Every user's public_html becomes web-accessible.",
            "Set `UserDir disabled` unless you need it.", _evidence(d))
    dangerous_modules = {
        "info_module": ("medium", "mod_info loaded",
                        "mod_info dumps full config; remove in production."),
        "dav_module": ("low", "mod_dav loaded",
                       "Remove WebDAV modules if unused."),
        "cgi_module": ("low", "mod_cgi loaded",
                       "Remove CGI if unused (smaller attack surface)."),
        "userdir_module": ("low", "mod_userdir loaded",
                           "Remove mod_userdir if unused."),
        "autoindex_module": ("low", "mod_autoindex loaded",
                             "Remove mod_autoindex so listings cannot "
                             "be enabled by accident."),
    }
    for d in get("loadmodule"):
        mod = d["args"][0].lower() if d["args"] else ""
        if mod in dangerous_modules:
            sev, title, fix = dangerous_modules[mod]
            add(sev, title, "Unused modules widen the attack surface.",
                fix, _evidence(d))

    # ------------------------------------------------------------------ PHP
    php_handler = False
    for d in get("sethandler") + get("addhandler") + get("addtype") + \
            get("forcetype"):
        v = d["value"].lower()
        if "php" in v:
            php_handler = True
            exts = [a.lstrip(".").lower() for a in d["args"][1:]
                    if a.startswith(".")] if d["name"] in (
                        "addhandler", "addtype") else []
            non_php = [e for e in exts if e not in ("php", "phtml", "phar")]
            if non_php:
                add("high", "PHP handler applied to non-PHP extensions",
                    "Files like .html/.txt/.jpg uploaded by users would "
                    "execute as PHP.",
                    "Only handle .php (prefer PHP-FPM via proxy:unix).",
                    _evidence(d))
            if "application/x-httpd-php" in v or "php-script" in v:
                add("medium", "mod_php handler (PHP runs as web user)",
                    "mod_php runs all sites as one user and couples PHP "
                    "to Apache; PHP-FPM pools isolate sites better.",
                    "Prefer PHP-FPM: `SetHandler "
                    "\"proxy:unix:/run/php/php-fpm.sock|fcgi://localhost\"`.",
                    _evidence(d))
    for d in get("php_admin_flag") + get("php_flag") + get("php_admin_value") \
            + get("php_value"):
        v = d["value"].lower()
        if "expose_php" in v and re.search(r"\bon\b", v):
            add("medium", "PHP expose_php On (X-Powered-By leaks version)",
                "Responses advertise the exact PHP version.",
                "Set `php_admin_flag expose_php Off`.", _evidence(d))
        if "display_errors" in v and re.search(r"\bon\b", v):
            add("high", "PHP display_errors On",
                "Error messages leak paths, queries and internals to "
                "visitors.",
                "Set `php_admin_flag display_errors Off` in production.",
                _evidence(d))
        if "allow_url_include" in v and re.search(r"\bon\b", v):
            add("high", "PHP allow_url_include On",
                "Remote file inclusion becomes possible.",
                "Set `php_admin_flag allow_url_include Off`.",
                _evidence(d))
        if "allow_url_fopen" in v and re.search(r"\bon\b", v):
            add("low", "PHP allow_url_fopen On",
                "PHP can fetch remote URLs; disable if the app does not "
                "need it.",
                "Set `php_admin_flag allow_url_fopen Off` if unused.",
                _evidence(d))
    if php_handler and not any(
            h["action"] == "unset" for h in headers.get("x-powered-by", [])):
        add("low", "X-Powered-By header not unset",
            "PHP/framework version may leak in X-Powered-By.",
            "Add `Header always unset X-Powered-By`.")

    # ------------------------------------------------------------- auth/misc
    for sec in sections_of(parsed, "directory", "location", "files",
                           "filesmatch", "directorymatch"):
        inner = {x["name"]: x for x in sec["directives"]}
        if "authtype" in inner:
            atype = inner["authtype"]["value"].strip().lower()
            in_http_vhost = any(t == "virtualhost" and ":80" in a
                                for t, a in inner["authtype"]["section_path"])
            if atype == "basic" and (in_http_vhost or not ssl_on):
                add("high", "HTTP Basic auth without HTTPS",
                    "Basic credentials are base64 — readable on the wire.",
                    "Serve auth only over HTTPS, or use a stronger scheme.",
                    _evidence(inner["authtype"]))
            if "require" not in inner:
                add("medium", "Auth configured but no Require in the block",
                    "Authentication without an authorization rule may let "
                    "everyone in.",
                    "Add `Require valid-user` (or specific users/groups).",
                    _sec_evidence(sec))
            if "authuserfile" in inner:
                p = inner["authuserfile"]["value"].strip().strip('"')
                if any(p.startswith(dr.strip().strip('"').rstrip("/") + "/")
                       for dr in docroots if dr.strip()):
                    add("high", "AuthUserFile inside the DocumentRoot",
                        "Password hash file may be downloadable.",
                        "Store .htpasswd outside the web root.",
                        _evidence(inner["authuserfile"]))
    for d in get("authldapurl"):
        if d["value"].strip().lower().startswith("ldap://"):
            add("medium", "AuthLDAPURL uses clear-text ldap://",
                "LDAP binds/searches travel unencrypted.",
                "Use ldaps:// (or StartTLS).", _evidence(d))
    for d in get("allow") + get("order") + get("deny"):
        # old 2.2 syntax (but <FilesMatch ^\.ht> Deny from all is fine-ish)
        if d["name"] in ("order",) or (d["name"] == "allow"):
            add("low", "Apache 2.2 access syntax (Order/Allow/Deny)",
                "Mixing 2.2 and 2.4 access control causes surprising "
                "results; use Require only.",
                "Replace with `Require all granted/denied` or Require ip.",
                _evidence(d))
            break
    for d in get("satisfy"):
        if d["value"].strip().lower() == "any":
            add("medium", "Satisfy Any weakens access control",
                "Either IP or password alone grants access.",
                "Use `Satisfy All` (default) so both checks must pass.",
                _evidence(d))
    for d in get("setenv") + get("setenvif") + get("header"):
        if re.search(r"(?i)\b(password|secret|api[_-]?key|token)\b\s*[:=]?\s*\S{4,}",
                     d["value"]) and "unset" not in d["value"].lower():
            add("high", "Secret-looking value hard-coded in config",
                "Secrets in httpd config leak with config backups/repos.",
                "Move secrets to a root-only file outside the web root / "
                "a secret manager; rotate the exposed value.",
                _evidence(d))
    if get("dbdparams"):
        add("high", "DBDParams may contain a database password",
            "Database credentials in config leak with the config file.",
            "Keep the file root-only (600), outside the web root, and "
            "rotate if it was shared.", _evidence(get("dbdparams")[0]))

    # ------------------------------------------------------- logging / misc
    if not get("errorlog"):
        add("low", "No ErrorLog configured",
            "Errors may go to a default location you never review.",
            "Set `ErrorLog ${APACHE_LOG_DIR}/error.log` (or your path).")
    if not get("customlog"):
        add("low", "No CustomLog (access log) configured",
            "Without access logs you cannot investigate incidents.",
            "Set `CustomLog ${APACHE_LOG_DIR}/access.log combined`.")
    for d in get("customlog") + get("errorlog"):
        if "/dev/null" in d["value"]:
            add("medium", "Logging sent to /dev/null",
                "Discarding logs blinds incident response.",
                "Log to a real file with rotation.", _evidence(d))
    d = last("loglevel")
    if d is not None:
        v = d["value"].lower()
        if "debug" in v or "trace" in v:
            add("medium", "LogLevel debug/trace in production",
                "Debug logs can contain secrets and fill disks.",
                "Use `LogLevel warn` in production.", _evidence(d))
        elif re.search(r"\binfo\b", v):
            add("low", "LogLevel info",
                "Info logging is verbose; warn is typical in production.",
                "Use `LogLevel warn`.", _evidence(d))
    if not get("serveradmin"):
        add("low", "ServerAdmin not set",
            "Error pages show a default/no contact address.",
            "Set `ServerAdmin you@example.com`.")
    if not get("servername"):
        add("low", "ServerName not set",
            "Apache may guess the hostname and leak internal names in "
            "redirects.",
            "Set `ServerName your-host.example.com`.")
    if not get("directoryindex"):
        add("low", "DirectoryIndex not set",
            "Default index handling may not match your app.",
            "Set e.g. `DirectoryIndex index.php index.html`.")
    if not get("errordocument"):
        add("low", "No custom ErrorDocument",
            "Default error pages reveal server details (with signature).",
            "Add e.g. `ErrorDocument 404 /404.html`.")
    if not sections_of(parsed, "limitexcept"):
        add("low", "HTTP methods not restricted (no <LimitExcept>)",
            "Unused methods (PUT/DELETE/OPTIONS...) stay available.",
            "Add `<LimitExcept GET POST HEAD> Require all denied "
            "</LimitExcept>` where it fits your app.")
    else:
        for sec in sections_of(parsed, "limitexcept"):
            if not _denied(sec):
                add("medium", "<LimitExcept> block does not deny",
                    "The method restriction does not actually deny others.",
                    "Put `Require all denied` inside <LimitExcept>.",
                    _sec_evidence(sec))
    d = last("secruleengine")
    if d is None:
        add("low", "ModSecurity SecRuleEngine not mentioned",
            "A WAF (ModSecurity + CRS) blocks common attacks; if you run "
            "it elsewhere, ignore this.",
            "Install/enable ModSecurity with `SecRuleEngine On`.")
    elif val("secruleengine").lower() == "off":
        add("high", "ModSecurity SecRuleEngine Off",
            "The WAF is installed but disabled.",
            "Set `SecRuleEngine On` (test in DetectionOnly first).",
            _evidence(d))
    elif val("secruleengine").lower() == "detectiononly":
        add("medium", "ModSecurity in DetectionOnly mode",
            "Attacks are logged but not blocked.",
            "Move to `SecRuleEngine On` after tuning false positives.",
            _evidence(d))
    for d in get("protocols"):
        if "h2c" in d["value"].lower().split():
            add("low", "Clear-text HTTP/2 (h2c) enabled",
                "h2c serves HTTP/2 without TLS.",
                "Use `Protocols h2 http/1.1` (h2 = TLS only).",
                _evidence(d))
    for d in get("include") + get("includeoptional"):
        if re.search(r"(passwd|shadow|\.env|secret)", d["value"].lower()):
            add("high", "Include of a sensitive file",
                "Including credential/secret files risks exposing them.",
                "Remove the Include; keep secrets out of httpd config.",
                _evidence(d))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["title"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]]
                             for f in findings))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {"name": name, "score": score, "grade": grade_for(score),
            "findings": findings, "counts": counts, "config": cfg}
