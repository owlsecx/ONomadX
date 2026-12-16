from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import json
import os
import re

from .hcl_parser import Block, Body, HCLError, json_to_body, parse_hcl, sub

# ═══════════════════════════════════════════════════════════════
# DOCUMENT LOADING & CLASSIFICATION
# ═══════════════════════════════════════════════════════════════


KIND_AGENT  = "agent"
KIND_JOB    = "job"
KIND_POLICY = "policy"
KIND_OTHER  = "other"

_AGENT_KEYS = {
    "data_dir", "server", "client", "bind_addr", "tls", "acl", "ports", "addresses",
    "advertise", "datacenter", "region", "vault", "telemetry", "ui", "log_level",
    "enable_debug", "limits", "audit", "plugin_dir", "leave_on_terminate",
    "leave_on_interrupt", "enable_syslog", "log_file", "disable_update_check",
    "http_api_response_headers", "autopilot", "sentinel", "keyring", "reporting",
}
_POLICY_BLOCKS = {"namespace", "node", "agent", "operator", "quota", "host_volume", "plugin",
                  "node_pool"}
_JOB_SUFFIXES = (".nomad", ".nomad.hcl", ".nomad.json")

class Doc:
    __slots__ = ("path", "text", "kind", "body", "fmt", "error", "name", "error_line")

    def __init__(self, path: Path) -> None:
        self.path = path
        self.text = ""
        self.kind = KIND_OTHER
        self.body: Optional[Body] = None
        self.fmt = "hcl"
        self.error = ""
        self.error_line = 0
        self.name = path.name

    @property
    def src(self) -> str:
        return str(self.path)

def _mkb(src: str, attrs: Dict[str, Any]) -> Body:
    b = Body(src)
    b.attrs.update({k: v for k, v in attrs.items() if v is not None})
    return b

def _job_json_to_body(obj: Dict[str, Any], src: str) -> Body:
    """Normalise `nomad job inspect` / API JSON (CamelCase) to HCL-shaped Bodies."""
    job = obj["Job"] if isinstance(obj.get("Job"), dict) else obj
    jb = _mkb(src, {"type": job.get("Type"), "namespace": job.get("Namespace"),
                    "datacenters": job.get("Datacenters"), "node_pool": job.get("NodePool"),
                    "meta": job.get("Meta") if isinstance(job.get("Meta"), dict) else None})
    for tg in [x for x in job.get("TaskGroups") or [] if isinstance(x, dict)]:
        g = _mkb(src, {"count": tg.get("Count"),
                       "meta": tg.get("Meta") if isinstance(tg.get("Meta"), dict) else None})
        for net in [x for x in tg.get("Networks") or [] if isinstance(x, dict)]:
            nb = _mkb(src, {"mode": net.get("Mode") or None})
            for pt in [x for x in net.get("ReservedPorts") or [] if isinstance(x, dict)]:
                nb.blocks.append(Block("port", [str(pt.get("Label", ""))],
                                       _mkb(src, {"static": pt.get("Value")}), 0, src))
            g.blocks.append(Block("network", [], nb, 0, src))
        for vname, vol in (tg.get("Volumes") or {}).items():
            if isinstance(vol, dict):
                g.blocks.append(Block("volume", [vname], _mkb(src, {
                    "type": vol.get("Type"), "source": vol.get("Source"),
                    "read_only": vol.get("ReadOnly")}), 0, src))
        for t in [x for x in tg.get("Tasks") or [] if isinstance(x, dict)]:
            tb = _mkb(src, {"driver": t.get("Driver", ""), "user": t.get("User") or None})
            for jk, hk in (("Config", "config"), ("Env", "env"), ("Meta", "meta")):
                if isinstance(t.get(jk), dict):
                    tb.attrs[hk] = t[jk]
            res = t.get("Resources")
            if isinstance(res, dict):
                tb.blocks.append(Block("resources", [], _mkb(src, {
                    "cpu": res.get("CPU"), "memory": res.get("MemoryMB"),
                    "memory_max": res.get("MemoryMaxMB") or None}), 0, src))
            for tp in [x for x in t.get("Templates") or [] if isinstance(x, dict)]:
                tb.blocks.append(Block("template", [], _mkb(src, {
                    "destination": tp.get("DestPath", ""), "perms": tp.get("Perms", "0644"),
                    "data": tp.get("EmbeddedTmpl", ""), "source": tp.get("SourcePath", ""),
                    "env": tp.get("Envvars", False)}), 0, src))
            for ar in [x for x in t.get("Artifacts") or [] if isinstance(x, dict)]:
                tb.blocks.append(Block("artifact", [], _mkb(src, {
                    "source": ar.get("GetterSource", ""), "options": ar.get("GetterOptions") or {},
                    "destination": ar.get("RelativeDest", "")}), 0, src))
            if isinstance(t.get("Vault"), dict):
                tb.blocks.append(Block("vault", [], _mkb(src, {
                    "policies": t["Vault"].get("Policies") or [], "role": t["Vault"].get("Role")}), 0, src))
            if isinstance(t.get("Identity"), dict):
                tb.blocks.append(Block("identity", [], _mkb(src, {
                    "env": t["Identity"].get("Env", False), "file": t["Identity"].get("File", False)}), 0, src))
            g.blocks.append(Block("task", [str(t.get("Name", "task"))], tb, 0, src))
        jb.blocks.append(Block("group", [str(tg.get("Name", "group"))], g, 0, src))
    top = Body(src)
    top.blocks.append(Block("job", [str(job.get("ID") or job.get("Name") or "job")], jb, 0, src))
    return top

def classify(body: Body, path: Path) -> str:
    types = {b.type for b in body.blocks}
    keys = set(body.attrs) | types
    low = path.name.lower()
    if "job" in types or low.endswith(_JOB_SUFFIXES):
        return KIND_JOB
    if types and types <= (_POLICY_BLOCKS | {"variables"}) and not (keys & (_AGENT_KEYS - {"plugin"})):
        for blk in body.blocks:
            if "policy" in blk.body.attrs or "capabilities" in blk.body.attrs or blk.type == "variables":
                return KIND_POLICY
            for inner in blk.body.blocks:
                if inner.type in ("variables", "path"):
                    return KIND_POLICY
    if keys & _AGENT_KEYS or ("plugin" in types and "data_dir" in keys):
        return KIND_AGENT
    if "plugin" in types and any(sub(b.body, "config") for b in body.blocks if b.type == "plugin"):
        return KIND_AGENT
    return KIND_OTHER

def load_doc(path: Path, max_kb: int = 4096) -> Doc:
    d = Doc(path)
    try:
        if path.stat().st_size > max_kb * 1024:
            d.error = f"file larger than {max_kb} KB — skipped"
            return d
        d.text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        d.error = f"cannot read: {e}"
        return d
    stripped = d.text.lstrip()
    if path.suffix.lower() == ".json" or stripped.startswith("{") and not stripped.startswith("{{"):
        try:
            obj = json.loads(d.text)
        except ValueError as e:
            if path.suffix.lower() == ".json":
                d.fmt = "json"
                d.error = f"invalid JSON: {e}"
                d.error_line = getattr(e, "lineno", 0)
                d.kind = KIND_OTHER
                return d
            obj = None
        if isinstance(obj, dict):
            d.fmt = "json"
            if "TaskGroups" in obj or isinstance(obj.get("Job"), dict):
                d.body = _job_json_to_body(obj, d.src)
                d.kind = KIND_JOB
                return d
            if isinstance(obj.get("Rules"), str) and ("Name" in obj or "Description" in obj):
                d.name = str(obj.get("Name") or path.stem)
                try:
                    d.body = parse_hcl(obj["Rules"], d.src)
                except HCLError as e:
                    d.error = f"policy rules: {e}"
                    return d
                d.kind = KIND_POLICY
                return d
            d.body = json_to_body(obj, d.src)
            d.kind = classify(d.body, path)
            return d
    try:
        d.body = parse_hcl(d.text, d.src)
    except HCLError as e:
        d.error = str(e)
        d.error_line = e.line
        low = path.name.lower()
        if low.endswith(_JOB_SUFFIXES):
            d.kind = KIND_JOB
        elif re.search(r"(?m)^\s*(data_dir|server|client|bind_addr|acl|tls)\b", d.text):
            d.kind = KIND_AGENT
        return d
    d.kind = classify(d.body, path)
    return d

_SKIP_DIRS = {".git", ".terraform", "node_modules", "__pycache__", ".venv", "venv",
              "alloc", "allocs", "raft", "serf"}
_CAND_SUFFIXES = (".hcl", ".json", ".nomad", ".policy", ".acl")

def is_candidate(p: Path) -> bool:
    low = p.name.lower()
    return low.endswith(_CAND_SUFFIXES) or low.endswith(_JOB_SUFFIXES)

def discover(base: Path, max_depth: int = 8, max_files: int = 500) -> List[Path]:
    """Find candidate Nomad files under base (read-only walk)."""
    out: List[Path] = []
    if base.is_file():
        return [base]
    if not base.is_dir():
        return out
    base_depth = len(base.parts)
    for root, dirs, files in os.walk(base, followlinks=False):
        rp = Path(root)
        depth = len(rp.parts) - base_depth
        dirs[:] = sorted(x for x in dirs if x not in _SKIP_DIRS and not x.startswith("."))
        if depth >= max_depth:
            dirs[:] = []
        for fn in sorted(files):
            p = rp / fn
            if is_candidate(p) and not p.is_symlink():
                out.append(p)
                if len(out) >= max_files:
                    return out
    return out

DEFAULT_SCAN_DIRS = ["/etc/nomad.d", "/etc/nomad", "/opt/nomad/config", "/opt/nomad/etc", "/opt/nomad/jobs",
                     "/usr/local/etc/nomad.d", "/srv/nomad", "/etc/nomad.d/policies", "/opt/nomad/policies"]
