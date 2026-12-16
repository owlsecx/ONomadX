from __future__ import annotations

from typing import Any, Dict, List

from .colour_design_system import C
from .finding_model import CATEGORIES, SEVERITIES, _SEV_PENALTY, _SEV_RANK

# ═══════════════════════════════════════════════════════════════
# SCORING
# ═══════════════════════════════════════════════════════════════


def severity_counts(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    c = {s: 0 for s in SEVERITIES}
    for f in findings:
        c[f["severity"]] = c.get(f["severity"], 0) + 1
    return c

def _letter(score: int, counts: Dict[str, int]) -> str:
    if score >= 97 and not counts.get("critical") and not counts.get("high") and not counts.get("medium"):
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"

def grade_color(g: str) -> str:
    return {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.CYAN, "C": C.YELLOW,
            "D": C.ORANGE, "F": C.RED + C.BOLD}.get(g, C.WHITE)

def _penalty(findings: List[Dict[str, Any]]) -> float:
    pen = 0.0
    per_rule: Dict[str, int] = {}
    for f in findings:
        p = _SEV_PENALTY.get(f["severity"], 0)
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += p if n == 0 else p * 0.25
    return pen

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts = severity_counts(findings)
    score = int(max(0, round(100 - _penalty(findings))))
    if counts.get("critical"):
        score = min(score, 59)
    elif counts.get("high"):
        score = min(score, 79)
    cats: Dict[str, Dict[str, Any]] = {}
    for key, name in CATEGORIES.items():
        ff = [f for f in findings if f["category"] == key]
        if not ff:
            continue
        cs = int(max(0, round(100 - _penalty(ff))))
        cats[key] = {"name": name, "score": cs, "findings": len(ff),
                     "worst": max((f["severity"] for f in ff), key=lambda s: _SEV_RANK[s])}
    return {"score": score, "grade": _letter(score, counts), "categories": cats}

def worst_severity(findings: List[Dict[str, Any]]) -> str:
    if not findings:
        return "none"
    return max((f["severity"] for f in findings), key=lambda s: _SEV_RANK[s])

def filter_min(res: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev not in _SEV_RANK or min_sev == "info":
        return res
    r = dict(res)
    r["findings"] = [f for f in res["findings"] if _SEV_RANK[f["severity"]] >= _SEV_RANK[min_sev]]
    r["stats"] = severity_counts(r["findings"])
    r["min_severity"] = min_sev
    return r

def fail_threshold_hit(res: Dict[str, Any], fail_on: str) -> bool:
    if not fail_on or fail_on == "none":
        return False
    thr = _SEV_RANK.get(fail_on, 99)
    return any(_SEV_RANK[f["severity"]] >= thr for f in res["findings"])
