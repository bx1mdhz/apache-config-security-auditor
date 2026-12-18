"""Demo Apache configs: good / mixed / bad. Fictional examples only.

The "bad" demo contains fake, non-working secret-shaped strings on
purpose, to show the hard-coded-secret check and evidence redaction.
Never put real secrets in httpd config files you share.
"""
from checker import audit_text

GOOD = r"""
ServerTokens Prod
ServerSignature Off
TraceEnable Off
FileETag None
HostnameLookups Off
UseCanonicalName Off
DirectorySlash On
Timeout 60
KeepAlive On
KeepAliveTimeout 5
LimitRequestBody 10485760
LimitRequestFields 100
LimitRequestFieldSize 8190
LimitRequestLine 8190
RequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500
User www-data
Group www-data
UserDir disabled
ProxyRequests Off
ProxyVia Off
SecRuleEngine On
Protocols h2 http/1.1
ServerAdmin admin@example.com
ServerName example.com
DirectoryIndex index.php index.html
ErrorDocument 404 /404.html
ErrorLog ${APACHE_LOG_DIR}/error.log
CustomLog ${APACHE_LOG_DIR}/access.log combined
LogLevel warn
LoadModule headers_module /usr/lib/apache2/modules/mod_headers.so
LoadModule ssl_module /usr/lib/apache2/modules/mod_ssl.so
LoadModule http2_module /usr/lib/apache2/modules/mod_http2.so
LoadModule rewrite_module /usr/lib/apache2/modules/mod_rewrite.so
LoadModule proxy_fcgi_module /usr/lib/apache2/modules/mod_proxy_fcgi.so
LoadModule security2_module /usr/lib/apache2/modules/mod_security2.so
<Directory />
    Options None
    AllowOverride None
    Require all denied
</Directory>
<FilesMatch "^\.ht">
    Require all denied
</FilesMatch>
<FilesMatch "(^\.|~$|\.(bak|old|swp|sql|env|log|ini|zip|tar|gz)$)">
    Require all denied
</FilesMatch>
Listen 80
Listen 443 https
<VirtualHost *:80>
    ServerName example.com
    Redirect permanent / https://example.com/
</VirtualHost>
<VirtualHost *:443>
    ServerName example.com
    DocumentRoot /var/www/html
    SSLEngine On
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
    SSLCipherSuiteTLSv1.3 TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384
    SSLHonorCipherOrder On
    SSLCompression Off
    SSLSessionTickets Off
    SSLStrictSNIVHostCheck On
    SSLCertificateFile /etc/letsencrypt/live/example.com/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/example.com/privkey.pem
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "SAMEORIGIN"
    Header always set Content-Security-Policy "default-src 'self'; frame-ancestors 'self'"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    Header always set Permissions-Policy "geolocation=(), microphone=(), camera=()"
    Header always set X-XSS-Protection "0"
    Header always unset X-Powered-By
    Header always edit Set-Cookie "(.*)" "$1; Secure; HttpOnly; SameSite=Lax"
    <Directory /var/www/html>
        Options -Indexes -FollowSymLinks -ExecCGI -Includes -MultiViews
        AllowOverride None
        Require all granted
        <LimitExcept GET POST HEAD>
            Require all denied
        </LimitExcept>
    </Directory>
    <FilesMatch "\.php$">
        SetHandler "proxy:unix:/run/php/php8.2-fpm.sock|fcgi://localhost"
    </FilesMatch>
    <Location /server-status>
        SetHandler server-status
        Require ip 127.0.0.1
    </Location>
</VirtualHost>
"""

MIXED = r"""
ServerTokens Minimal
ServerSignature Off
TraceEnable Off
Timeout 60
LimitRequestBody 10485760
LimitRequestFields 100
LimitRequestFieldSize 8190
LimitRequestLine 8190
RequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500
User www-data
Group www-data
UserDir disabled
ProxyRequests Off
SecRuleEngine On
ServerAdmin admin@shop.example.com
ServerName shop.example.com
DocumentRoot /var/www/shop
DirectoryIndex index.php index.html
ErrorDocument 404 /404.html
ErrorLog /var/log/apache2/error.log
CustomLog /var/log/apache2/access.log combined
LogLevel warn
Listen 80
Listen 443 https
<Directory />
    Options None
    AllowOverride None
    Require all denied
</Directory>
<FilesMatch "^\.ht">
    Require all denied
</FilesMatch>
<FilesMatch "(^\.|~$|\.(bak|old|swp|sql|env|log|ini)$)">
    Require all denied
</FilesMatch>
<VirtualHost *:443>
    ServerName shop.example.com
    DocumentRoot /var/www/shop
    SSLEngine On
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCipherSuite ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384
    SSLHonorCipherOrder On
    SSLCompression Off
    SSLSessionTickets Off
    SSLStrictSNIVHostCheck On
    SSLCertificateFile /etc/ssl/certs/shop.crt
    SSLCertificateKeyFile /etc/ssl/private/shop.key
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "SAMEORIGIN"
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
    Header always set Content-Security-Policy "default-src 'self'"
    Header always set Permissions-Policy "geolocation=(), camera=()"
    ProxyPass /api/ http://127.0.0.1:8080/
    <Directory /var/www/shop>
        Options Indexes FollowSymLinks
        AllowOverride None
        Require all granted
        <LimitExcept GET POST HEAD>
            Require all denied
        </LimitExcept>
    </Directory>
</VirtualHost>
<VirtualHost *:80>
    ServerName shop.example.com
    Redirect permanent / https://shop.example.com/
</VirtualHost>
"""

BAD = r"""
ServerTokens Full
ServerSignature On
TraceEnable Extended
FileETag All
HostnameLookups On
UseCanonicalName On
DirectorySlash Off
Timeout 0
KeepAliveTimeout 60
LimitRequestBody 0
LimitRequestFields 0
LimitRequestFieldSize 999999
LimitRequestLine 999999
RequestReadTimeout header=0 body=0
User root
Group root
UserDir public_html
ProxyRequests On
ProxyVia On
SecRuleEngine Off
Protocols h2c http/1.1
IndexOptions FancyIndexing
LoadModule info_module /usr/lib/apache2/modules/mod_info.so
LoadModule dav_module /usr/lib/apache2/modules/mod_dav.so
LoadModule cgi_module /usr/lib/apache2/modules/mod_cgi.so
LoadModule userdir_module /usr/lib/apache2/modules/mod_userdir.so
LoadModule autoindex_module /usr/lib/apache2/modules/mod_autoindex.so
ScriptAlias /cgi-bin/ /usr/lib/cgi-bin/
Alias /etc/ /etc/
SetEnv API_KEY=fake-secret-value-12345
DBDParams "host=localhost dbname=app user=app password=fake-password-123"
Listen 80
Listen 443 https
<Directory />
    Options All
    AllowOverride All
    Require all granted
</Directory>
<VirtualHost *:80>
    DocumentRoot /var/www/html
    <Directory /var/www/html>
        Options Indexes ExecCGI Includes FollowSymLinks MultiViews
        AllowOverride All
        Require all granted
        Satisfy Any
        AuthType Basic
        AuthName "Admin"
        AuthUserFile /var/www/html/.htpasswd
    </Directory>
    Dav On
    AddHandler application/x-httpd-php .html .txt .jpg
    php_admin_flag expose_php On
    php_admin_flag display_errors On
    php_admin_flag allow_url_include On
    php_admin_flag allow_url_fopen On
    Header set Access-Control-Allow-Origin "*"
    Header set Access-Control-Allow-Credentials "true"
    Header set Set-Cookie "session=abc; Path=/"
    Header set X-XSS-Protection "1; mode=block"
    Header set Content-Security-Policy "default-src * 'unsafe-inline' 'unsafe-eval'"
    <Location /server-status>
        SetHandler server-status
        Require all granted
    </Location>
    <Location /server-info>
        SetHandler server-info
        Require all granted
    </Location>
    <Proxy *>
        Require all granted
    </Proxy>
</VirtualHost>
<VirtualHost *:443>
    ServerName bad.example.com
    DocumentRoot /etc
    SSLEngine On
    SSLProtocol all +SSLv3 +TLSv1
    SSLCipherSuite RC4-SHA:DES-CBC3-SHA:EXP-RC4-MD5:NULL-SHA
    SSLHonorCipherOrder Off
    SSLCompression On
    SSLSessionTickets On
    SSLInsecureRenegotiation On
    SSLProxyEngine On
    SSLOptions +ExportCertData
    SSLCertificateKeyFile /etc/privkey.pem
    Redirect /old http://bad.example.com/old
    AuthLDAPURL ldap://ldap.example.com/ou=people,dc=example,dc=com
</VirtualHost>
ErrorLog /dev/null
CustomLog /dev/null combined
LogLevel debug
"""

DEMO_CONFIGS = {
    "good": ("Good (hardened HTTPS site)", GOOD),
    "mixed": ("Mixed (works, several gaps)", MIXED),
    "bad": ("Bad (dangerous everywhere)", BAD),
}


def run_demo(key):
    if key not in DEMO_CONFIGS:
        return None
    label, text = DEMO_CONFIGS[key]
    result = audit_text(text, label)
    result["demo_key"] = key
    return result
