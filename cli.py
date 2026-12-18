"""CLI: python cli.py --demo good | --file httpd.conf [--out report.md]"""
import argparse, os, sys
import db as dbmod
from checker import audit_text
from demo_data import DEMO_CONFIGS, run_demo
from report import to_markdown
DB=os.path.join(os.path.dirname(os.path.abspath(__file__)),"apache_audits.db")
def main(argv=None):
    p=argparse.ArgumentParser(description="Offline Apache config security auditor (your own config only; never contacts a server)")
    p.add_argument("--demo",choices=sorted(DEMO_CONFIGS)); p.add_argument("--list-demos",action="store_true")
    p.add_argument("--file",help="file with your Apache config, e.g. httpd.conf or a vhost .conf")
    p.add_argument("--name",default="My Apache config"); p.add_argument("--out",help="write Markdown report")
    p.add_argument("--list",action="store_true",help="list saved audits"); p.add_argument("--no-save",action="store_true")
    a=p.parse_args(argv)
    if a.list_demos:
        print("\n".join(sorted(DEMO_CONFIGS))); return 0
    if a.list:
        with dbmod.init_db(DB) as c:
            for r in dbmod.list_audits(c): print(f"#{r['id']} {r['name']} {r['score']}/100 {r['grade']} {r['created_at']}")
        return 0
    if a.demo: result=run_demo(a.demo)
    elif a.file:
        with open(a.file,encoding="utf-8") as fh: result=audit_text(fh.read(),a.name)
    else: p.print_help(); return 2
    print(f"{result['name']}: {result['score']}/100 grade {result['grade']}")
    for f in result["findings"]: print(f"[{f['severity']}] {f['title']} — Fix: {f['fix']}")
    if not result["findings"]: print("No findings.")
    if a.out:
        with open(a.out,"w",encoding="utf-8") as fh: fh.write(to_markdown(result))
        print(f"Report written to {a.out}")
    if not a.no_save:
        with dbmod.init_db(DB) as c: print(f"Saved as audit #{dbmod.save_audit(c,result)}")
    return 0
if __name__=="__main__": sys.exit(main())
