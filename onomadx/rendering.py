from __future__ import annotations

from typing import Any, Dict, List

from .colour_design_system import C, color
from .document_loading import KIND_AGENT, KIND_JOB, KIND_POLICY
from .finding_model import SEVERITIES, _SEV_COLOR, sev_label
from .scoring import grade_color
from .ui_primitives import info, ok, print_header, section, table, wrap_print

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════


def score_bar(score: int, width: int = 24) -> str:
    filled = int(width * max(0, min(score, 100)) / 100)
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 60 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def _loc(f: Dict[str, Any]) -> str:
    return f"{f['file']}:{f['line']}" if f.get("line") else f["file"]

def render_score(res: Dict[str, Any]) -> None:
    sc = res["score"]
    g = sc["grade"]
    print()
    print(f"  {color('Score', C.BOLD)}  {score_bar(sc['score'])}  "
          f"{color(str(sc['score']) + '/100', C.WHITE + C.BOLD)}   "
          f"{color('Grade', C.BOLD)} {color(' ' + g + ' ', grade_color(g))}")
    st = res["stats"]
    parts = [color(f"{s}:{st.get(s, 0)}", _SEV_COLOR[s]) for s in SEVERITIES]
    print("  " + "  ".join(parts))

def render_summary(res: Dict[str, Any]) -> None:
    section("Summary")
    kinds: Dict[str, int] = {}
    for m in res["files"]:
        kinds[m["kind"]] = kinds.get(m["kind"], 0) + 1
    info(f"Files audited : {len(res['files'])}  "
         f"(agent {kinds.get(KIND_AGENT, 0)}, job {kinds.get(KIND_JOB, 0)}, policy {kinds.get(KIND_POLICY, 0)})"
         f"   skipped: {res.get('skipped', 0)}")
    info(f"Agent groups  : {res.get('agent_groups', 0)} (files in one directory are merged like nomad agent -config=dir)")
    info(f"Findings      : {len(res['findings'])}   elapsed {res.get('elapsed', 0)}s")
    if res.get("root"):
        info(f"Offline root  : {res['root']}")

def render_findings(res: Dict[str, Any], verbose: bool = True) -> None:
    ff = res["findings"]
    if not ff:
        ok("No findings — configuration matches ONomadX hardening baseline.")
        return
    cur = ""
    for f in ff:
        if f["severity"] != cur:
            cur = f["severity"]
            section(f"{cur.upper()} ({res['stats'].get(cur, 0)})")
        print(f"  {sev_label(f['severity'])} {color(f['rule'], C.CYAN)}  {color(f['title'], C.WHITE)}")
        print(f"      {color('at', C.DIM)} {color(_loc(f), C.BLUE)}"
              + (color(f"  [{f['object']}]", C.DIM) if f.get("object") else ""))
        if f.get("evidence"):
            print(f"      {color('›', C.DIM)} {color(f['evidence'], C.YELLOW)}")
        if verbose:
            print(f"      {color(f['cwe'] + ' · ATT&CK ' + f['attack'] + ' ' + f['attack_name'], C.DIM)}")
            wrap_print("fix: " + f["remediation"], indent=6, clr=C.GREEN)

def render_categories(res: Dict[str, Any]) -> None:
    cats = res["score"]["categories"]
    if not cats:
        ok("No category has findings.")
        return
    rows = []
    for key, c in sorted(cats.items(), key=lambda kv: kv[1]["score"]):
        rows.append([c["name"], score_bar(c["score"], 16) + " " + str(c["score"]),
                     str(c["findings"]), color(c["worst"], _SEV_COLOR[c["worst"]])])
    table(["Category", "Score", "Findings", "Worst"], rows)

def top_actions(res: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen = set()
    out = []
    for f in res["findings"]:
        if f["rule"] in seen:
            continue
        seen.add(f["rule"])
        out.append(f)
        if len(out) >= n:
            break
    return out

def render_result(res: Dict[str, Any], verbose: bool = True) -> None:
    print_header("ONomadX Audit Report")
    render_summary(res)
    render_score(res)
    render_findings(res, verbose)
    acts = top_actions(res)
    if acts:
        section("Top actions")
        for i, f in enumerate(acts, 1):
            print(f"  {color(str(i) + '.', C.GREEN)} {color(f['rule'], C.CYAN)} {f['title']}")
            wrap_print(f["remediation"], indent=7)
