from __future__ import annotations

from typing import Optional
import csv
import io
import json
import textwrap

from .exports import _md_esc
from .finding_model import CATEGORIES
from .rule_catalogue import RULES, rule_ids

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE OUTPUT / EXPLAIN
# ═══════════════════════════════════════════════════════════════


def explain_rule(rid: str) -> Optional[str]:
    r = RULES.get(rid.strip().upper())
    if r is None:
        return None
    L = [
        f"{r['id']}  [{r['severity'].upper()}]  {r['title']}",
        f"Category    : {CATEGORIES.get(r['category'], r['category'])}",
        f"CWE         : {r['cwe']}",
        f"MITRE ATT&CK: {r['attack']} {r['attack_name']}",
        "",
        "Why it matters:",
    ]
    L.extend("  " + ln for ln in textwrap.wrap(r["description"], 76))
    L.append("")
    L.append("Remediation:")
    L.extend("  " + ln for ln in textwrap.wrap(r["remediation"], 76))
    return "\n".join(L) + "\n"

def _list_rules_text(fmt: str) -> str:
    ids = rule_ids()
    if fmt == "json":
        return json.dumps([RULES[i] for i in ids], indent=2) + "\n"
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cwe", "attack", "remediation"])
        for i in ids:
            r = RULES[i]
            w.writerow([i, r["severity"], r["category"], r["title"], r["cwe"], r["attack"], r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["# ONomadX rule catalogue", "", f"{len(ids)} rules.", "",
             "| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for i in ids:
            r = RULES[i]
            L.append(f"| {i} | {r['severity']} | {r['category']} | {_md_esc(r['title'])} | {r['cwe']} | {r['attack']} |")
        return "\n".join(L) + "\n"
    L = [f"ONomadX rule catalogue — {len(ids)} rules", ""]
    for i in ids:
        r = RULES[i]
        L.append(f"{i}  {r['severity']:<8} {r['category']:<9} {r['cwe']:<9} {r['attack']:<10} {r['title']}")
    return "\n".join(L) + "\n"
