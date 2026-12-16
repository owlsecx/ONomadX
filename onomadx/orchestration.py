from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List
import time

from .identity_constants import __edition__, __version__
from .acl_checks import check_policy
from .agent_checks import check_agent
from .audit_context import Ctx, Emitter
from .config import CONFIG
from .document_loading import Doc, KIND_AGENT, KIND_JOB, KIND_OTHER, KIND_POLICY, discover, load_doc
from .finding_model import _SEV_RANK
from .job_checks import check_job
from .scoring import compute_score, severity_counts
from .secret_perms import _SECRET_RULES, scan_secrets

# ═══════════════════════════════════════════════════════════════
# ORCHESTRATION
# ═══════════════════════════════════════════════════════════════


def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    out = []
    for f in findings:
        k = (f["rule"], f["file"], f["line"], f["evidence"], f.get("object", ""))
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"], f["file"], f["line"]))

def collect_paths(inputs: List[Path], ctx: Ctx) -> List[Path]:
    paths: List[Path] = []
    mx = int(CONFIG.get("max_files", 500))
    for p in inputs:
        if p.is_dir():
            paths.extend(discover(p, int(CONFIG.get("max_depth", 8)), mx))
        elif p.is_file():
            paths.append(p)
    seen = set()
    uniq = []
    for p in paths:
        rp = str(p.resolve()) if p.exists() else str(p)
        if rp not in seen:
            seen.add(rp)
            uniq.append(p)
    return uniq[:mx]

def audit_paths(inputs: List[Path], ctx: Ctx) -> Dict[str, Any]:
    t0 = time.time()
    paths = collect_paths(inputs, ctx)
    docs = [load_doc(p, int(CONFIG.get("max_file_kb", 4096))) for p in paths]
    texts = {d.src: d.text for d in docs}
    em = Emitter(texts)
    agents_by_dir: Dict[str, List[Doc]] = {}
    files_meta: List[Dict[str, Any]] = []
    for d in docs:
        files_meta.append({"file": d.src, "kind": d.kind, "format": d.fmt,
                           "error": d.error})
        if d.error and d.kind != KIND_OTHER or (d.error and d.path.suffix.lower() in (".nomad", ".hcl")
                                                   and d.body is None and d.text):
            em.add("ONX-086", d.src, d.error_line, d.error[:160])
        if d.body is None:
            continue
        if d.kind == KIND_AGENT:
            agents_by_dir.setdefault(str(d.path.parent), []).append(d)
        elif d.kind == KIND_JOB:
            check_job(d, em)
        elif d.kind == KIND_POLICY:
            check_policy(d, em)
    for _dir, group in sorted(agents_by_dir.items()):
        check_agent(group, em, ctx)
    flagged = {(f["file"], f["line"]) for f in em.out if f["rule"] in _SECRET_RULES and f["line"]}
    for d in docs:
        if d.text and (d.kind != KIND_OTHER or d.error):
            scan_secrets(d, em, ctx, flagged)
    findings = sort_findings(dedupe(em.out))
    audited = [m for m in files_meta if m["kind"] != KIND_OTHER]
    res = {
        "tool": "ONomadX", "version": __version__, "edition": __edition__,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "inputs": [str(p) for p in inputs], "root": str(ctx.root) if ctx.root else "",
        "files": audited, "skipped": len(files_meta) - len(audited),
        "agent_groups": len(agents_by_dir),
        "findings": findings, "elapsed": round(time.time() - t0, 3),
    }
    res["score"] = compute_score(findings)
    res["stats"] = severity_counts(findings)
    return res
