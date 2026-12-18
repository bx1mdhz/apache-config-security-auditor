"""SQLite history of Apache audits (summary + findings, never raw config)."""
import json, sqlite3
from datetime import datetime, timezone
SCHEMA="""CREATE TABLE IF NOT EXISTS audits(
 id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,score INTEGER,grade TEXT,
 findings_json TEXT NOT NULL,config_json TEXT NOT NULL,demo_key TEXT,created_at TEXT NOT NULL);"""
def connect(path):
    c=sqlite3.connect(path); c.row_factory=sqlite3.Row; return c
def init_db(path):
    c=connect(path); c.executescript(SCHEMA); c.commit(); return c
def save_audit(conn,audit):
    cur=conn.execute("INSERT INTO audits(name,score,grade,findings_json,config_json,demo_key,created_at) VALUES(?,?,?,?,?,?,?)",
      (audit.get("name",""),audit.get("score"),audit.get("grade"),json.dumps(audit.get("findings",[])),
       json.dumps(audit.get("config",{})),audit.get("demo_key"),datetime.now(timezone.utc).isoformat()))
    conn.commit(); return cur.lastrowid
def list_audits(conn,limit=20):
    return [dict(r) for r in conn.execute("SELECT id,name,score,grade,demo_key,created_at FROM audits ORDER BY id DESC LIMIT ?",(limit,)).fetchall()]
def get_audit(conn,audit_id):
    row=conn.execute("SELECT * FROM audits WHERE id=?",(audit_id,)).fetchone()
    if row is None: return None
    a=dict(row); a["findings"]=json.loads(a["findings_json"]); a["config"]=json.loads(a["config_json"])
    a["counts"]={}
    for f in a["findings"]: a["counts"][f["severity"]]=a["counts"].get(f["severity"],0)+1
    return a
