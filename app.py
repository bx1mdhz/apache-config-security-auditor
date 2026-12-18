"""Apache Config Security Auditor — Flask web UI (port 3131, offline only)."""
import os
from flask import Flask, abort, redirect, render_template, request, url_for
import db as dbmod
from checker import audit_text
from demo_data import DEMO_CONFIGS, run_demo
from report import to_markdown
DEFAULT_DB=os.path.join(os.path.dirname(os.path.abspath(__file__)),"apache_audits.db")
EXAMPLE="""ServerTokens Full
ServerSignature On
TraceEnable On
DocumentRoot /var/www/html
<Directory /var/www/html>
    Options Indexes FollowSymLinks
    AllowOverride All
    Require all granted
</Directory>
<VirtualHost *:80>
    ServerName example.com
    DocumentRoot /var/www/html
</VirtualHost>
"""
def create_app(db_path=None):
    app=Flask(__name__); app.config["DB_PATH"]=db_path or DEFAULT_DB
    def conn(): return dbmod.init_db(app.config["DB_PATH"])
    def save(result):
        with conn() as c: aid=dbmod.save_audit(c,result)
        return redirect(url_for("show_audit",audit_id=aid))
    @app.route("/")
    def index():
        with conn() as c: history=dbmod.list_audits(c)
        return render_template("index.html",demos=DEMO_CONFIGS,history=history,example=EXAMPLE)
    @app.route("/audit",methods=["POST"])
    def audit():
        demo=(request.form.get("demo") or "").strip()
        if demo:
            result=run_demo(demo)
            if result is None: abort(404)
            return save(result)
        text=request.form.get("input") or ""
        upload=request.files.get("file")
        if upload and upload.filename:
            text=upload.read().decode("utf-8",errors="replace")
        name=(request.form.get("name") or "My Apache config").strip()
        try: result=audit_text(text,name)
        except Exception as e:
            with conn() as c: history=dbmod.list_audits(c)
            return render_template("index.html",demos=DEMO_CONFIGS,history=history,example=EXAMPLE,error=f"Could not audit input: {e}"),400
        return save(result)
    @app.route("/audit/<int:audit_id>")
    def show_audit(audit_id):
        with conn() as c: audit=dbmod.get_audit(c,audit_id)
        if audit is None: abort(404)
        return render_template("report.html",audit=audit)
    @app.route("/audit/<int:audit_id>.md")
    def show_markdown(audit_id):
        with conn() as c: audit=dbmod.get_audit(c,audit_id)
        if audit is None: abort(404)
        return app.response_class(to_markdown(audit),mimetype="text/markdown")
    return app
if __name__=="__main__":
    create_app().run(host="127.0.0.1",port=3131,debug=False)
