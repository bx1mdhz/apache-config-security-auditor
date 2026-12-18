"""Markdown report export."""
def to_markdown(audit):
    lines=[f"# Apache Config Security Audit — {audit.get('name','')}", "",
      f"**Score:** {audit.get('score')}/100  **Grade:** {audit.get('grade')}","",
      "> Offline analysis of Apache config text only — no server was contacted and httpd was not run. Only audit config you own or have written permission to test. Secret values are redacted.","",
      "## Config summary",""]
    cfg=audit.get("config") or {}
    for k in ("directive_count","section_count","virtual_hosts","document_roots",
              "listen","server_names","modules_loaded","ssl_enabled",
              "unbalanced_sections"):
        if k in cfg: lines.append(f"- **{k}:** `{cfg[k]}`")
    lines+=["","## Findings",""]
    if not audit.get("findings"): lines.append("No findings. This Apache config looks good.")
    for f in audit.get("findings",[]):
        lines+=[f"### [{f['severity'].upper()}] {f['title']}","",f["detail"],"",
                f"**Evidence:** `{f.get('evidence','')}`","",f"**Fix:** {f['fix']}",""]
    lines+=["---","","BY: KADIM Mohamed",""]
    return "\n".join(lines)
