# Apache Config Security Auditor

Offline security audit of **Apache httpd configuration you own**. Paste or
upload a `.conf` file (main config or a virtual-host file) and get a 0–100
score, a letter grade, and findings with severity, evidence (line number,
secrets redacted), why it matters, and the exact fix.

> ⚠️ **Legal warning:** Only audit Apache config you own or have written
> permission to test. This tool is defensive and fully offline: it never
> contacts a server, never runs `httpd`/`apachectl`, and needs no
> credentials — it only reads the config text you give it. There is no
> exploit and no scanning of any kind. Your raw config is not stored; the
> history database keeps only a summary (virtual hosts, document roots,
> listen ports, loaded modules) and the findings. Secret-looking values
> found in evidence are redacted.

## What it checks

- **Information disclosure:** `ServerTokens` (Full/OS/Minimal vs `Prod`),
  `ServerSignature`, `TraceEnable` (TRACE/XST, `Extended` is critical),
  `FileETag` inode leakage, `HostnameLookups`, `UseCanonicalName`,
  `DirectorySlash Off`, fancy index listings
- **Directory & file exposure:** `Options Indexes` (directory listing),
  `ExecCGI`, `Includes` (SSI), `FollowSymLinks`, `MultiViews`,
  `Options All`; `AllowOverride All`/partial (.htaccess risk); missing
  `<FilesMatch "^\.ht">` deny rule (.htaccess/.htpasswd download);
  sensitive/backup files not denied (.env, .git, .bak, .sql, .swp, logs);
  missing `<Directory />` deny-by-default, or `<Directory />` granting
  everyone (critical); dangerous `DocumentRoot` (`/etc`, `/usr`, …);
  `Alias`/`ScriptAlias` exposing system paths; no `<Directory>` block for
  the document root
- **Privilege:** workers running as `User root` / `Group root` (critical/
  high), `SuexecUserGroup`/`AssignUserID` root, missing `User`
- **TLS:** no HTTPS at all, `SSLEngine Off` in a `:443` host, HTTP host
  without an HTTPS redirect, redirects down to plain HTTP, obsolete
  `SSLProtocol` (SSLv2/SSLv3/TLS 1.0/1.1, `all` without disabling them),
  weak `SSLCipherSuite` (RC4/DES/3DES/EXPORT/NULL/MD5/anonymous),
  `SSLHonorCipherOrder`, `SSLCompression` (CRIME), `SSLSessionTickets`,
  `SSLInsecureRenegotiation`, missing certificate, private key inside the
  document root (critical), `SSLStrictSNIVHostCheck`, unverified
  `SSLProxyEngine` backends, `SSLOptions +ExportCertData`
- **Security headers:** HSTS (missing, short max-age, no
  includeSubDomains, not `always`), `X-Content-Type-Options: nosniff`,
  clickjacking (`X-Frame-Options`/CSP frame-ancestors), CSP (missing,
  `unsafe-inline`/`unsafe-eval`, no default-src), `Referrer-Policy`,
  `Permissions-Policy`, deprecated `X-XSS-Protection: 1`, CORS
  `Access-Control-Allow-Origin: *` (critical with credentials),
  `Set-Cookie` without `Secure`/`HttpOnly`
- **Limits & DoS:** `Timeout`, `KeepAliveTimeout`, `LimitRequestBody`,
  `LimitRequestFields`/`FieldSize`/`Line`, `RequestReadTimeout`
  (slowloris, including disabled `=0`)
- **Dangerous features:** `/server-status` (mod_status) and
  `/server-info` (mod_info) open to everyone (critical), `<Proxy *>`
  granted to everyone, `ProxyRequests On` open forward proxy (critical),
  `ProxyVia`, clear-text `ProxyPass` backends, `Dav On` (WebDAV),
  `UserDir` publishing `~/public_html`, loading mod_info/mod_dav/mod_cgi/
  mod_userdir/mod_autoindex
- **PHP:** PHP handler on non-PHP extensions (.html/.txt/.jpg upload →
  code execution), mod_php vs PHP-FPM, `expose_php`, `display_errors`,
  `allow_url_include`, `allow_url_fopen`, `X-Powered-By` not unset
- **Auth & secrets:** HTTP Basic auth without HTTPS, auth block with no
  `Require`, `AuthUserFile` inside the document root, clear-text
  `ldap://`, Apache 2.2 `Order/Allow/Deny` syntax, `Satisfy Any`,
  hard-coded secret-looking values in `SetEnv`/`Header`, `DBDParams`
  passwords (evidence redacted)
- **Logging & misc:** missing `ErrorLog`/`CustomLog`, logging to
  `/dev/null`, `LogLevel debug`/`info`, missing `ServerAdmin`/
  `ServerName`/`DirectoryIndex`/`ErrorDocument`, unrestricted HTTP
  methods (no `<LimitExcept>`), ModSecurity `SecRuleEngine`
  Off/DetectionOnly/missing, clear-text HTTP/2 (`h2c`), including
  sensitive files, unbalanced `<Section>` tags

The reader is a tolerant line/section parser (standard library only):
comments (including `#` inside quotes), backslash line continuations,
quoted arguments and nested `<Directory>`/`<VirtualHost>`/`<Location>`/
`<FilesMatch>`/`<LimitExcept>` blocks are handled, and directive names are
case-insensitive.

Scoring: start at 100, deduct per finding (critical 25, high 15,
medium 8, low 3, info 0). Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40,
F < 40.

## Demos

| Demo | Score | Grade | What it shows |
|------|-------|-------|---------------|
| `good` | 100/100 | A | Hardened HTTPS site: `ServerTokens Prod`, TRACE off, no listing, `.ht`/backup files denied, TLS 1.2/1.3 only with strong ciphers, full security headers, PHP-FPM, localhost-only server-status, ModSecurity on — no findings |
| `mixed` | 70/100 | C | Mostly hardened, but directory listing on, `ServerTokens Minimal`, FollowSymLinks, clear-text local backend proxy, missing Referrer-Policy/FileETag |
| `bad` | 0/100 | F | Root workers, open proxy, public server-status/info, `DocumentRoot /etc`, SSLv3/TLS 1.0 + RC4/DES ciphers, PHP on .html with display_errors, CORS `*` with credentials, fake hard-coded secrets (redacted), WebDAV, debug logging to /dev/null |

## Run the web UI

```bash
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:3131
```

Pick a demo (good / mixed / bad), paste your own config text, or upload a
`.conf` file. Every audit is saved to a local SQLite history
(`apache_audits.db`) and can be exported as Markdown from the report page.

## Use the CLI

```bash
python cli.py --list-demos
python cli.py --demo good
python cli.py --file /etc/apache2/sites-available/mysite.conf --name "Production"
python cli.py --file httpd.conf --out report.md
python cli.py --list          # saved audits
python cli.py --demo bad --no-save
```

Tip: on your own server, `apachectl -S` and `apachectl -M` show which
files/modules are actually loaded — audit each included file, since this
tool only sees the text you give it.

## Tests

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q
```

Tests cover the parser (comments, continuations, sections, unbalanced
tags), every check above (trigger and non-trigger), scoring/grades,
redaction, the database, the Markdown report, the Flask UI (including
file upload), and the CLI.

## Limitations

- Static analysis of the text you paste: `Include`d files, environment
  variables (`${APACHE_LOG_DIR}`), `<IfModule>` conditions and distro
  defaults are not resolved, so audit each included file and confirm
  defaults on your server. A few findings are "confirm this exists
  elsewhere" hints (e.g. headers set by a reverse proxy in front).
- It checks the configuration as written, not filesystem permissions:
  document-root ownership/modes, key file permissions (should be
  root-only, 600) and .htaccess files actually present on disk cannot be
  seen from config text — check those on the server.
- It is not a full httpd parser: complex `<If>` expressions and
  macro modules are read approximately.

## License

MIT — see [LICENSE](LICENSE).

---

BY: KADIM Mohamed
