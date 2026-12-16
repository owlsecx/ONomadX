from __future__ import annotations

from typing import Any, Dict, List, Optional
import json
import re

# ═══════════════════════════════════════════════════════════════
# VALUE HELPERS
# ═══════════════════════════════════════════════════════════════


def truthy(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    if isinstance(v, str):
        return v.strip().lower() in ("true", "1", "yes", "on", "enabled")
    return False

def explicit_false(v: Any) -> bool:
    if v is None:
        return False
    if isinstance(v, str):
        return v.strip().lower() in ("false", "0", "no", "off", "disabled")
    return not truthy(v)

def as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    if isinstance(v, str) and "," in v and not v.strip().startswith(("[", "{")):
        return [x.strip() for x in v.split(",") if x.strip()]
    return [v]

def first_dict(v: Any) -> Dict[str, Any]:
    if isinstance(v, dict):
        return v
    if isinstance(v, list):
        for x in v:
            if isinstance(x, dict):
                return x
    return {}

def all_dicts(v: Any) -> List[Dict[str, Any]]:
    if isinstance(v, dict):
        return [v]
    if isinstance(v, list):
        return [x for x in v if isinstance(x, dict)]
    return []

def sval(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (dict, list)):
        return json.dumps(v)
    return str(v)

_DUR_RE = re.compile(r"(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h|d)?")
_DUR_H = {"ns": 1 / 3.6e12, "us": 1 / 3.6e9, "µs": 1 / 3.6e9, "ms": 1 / 3.6e6,
          "s": 1 / 3600, "m": 1 / 60, "h": 1.0, "d": 24.0, None: 1 / 3600}

def duration_hours(v: Any) -> Optional[float]:
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v) / 3600.0
    if not isinstance(v, str) or not v.strip():
        return None
    total = 0.0
    found = False
    for m in _DUR_RE.finditer(v.strip()):
        found = True
        total += float(m.group(1)) * _DUR_H.get(m.group(2), 1 / 3600)
    return total if found else None

def is_dynamic(v: Any) -> bool:
    s = sval(v)
    return "${" in s or "{{" in s or "%{" in s or s.startswith(("var.", "local.", "env("))

def mask(s: Any) -> str:
    t = sval(s)
    if len(t) <= 8:
        return "****"
    return t[:4] + "…" + "*" * 6 + t[-2:]

_WILDCARD_ADDRS = ("0.0.0.0", "::", "[::]", "*", "0:0:0:0:0:0:0:0")

def is_wildcard_addr(a: Any) -> bool:
    s = sval(a).strip().strip('"')
    if not s:
        return False
    host = s.rsplit(":", 1)[0] if s.count(":") == 1 else s
    return host in _WILDCARD_ADDRS or "GetAllInterfaces" in s or "GetPublicIP" in s

def is_loopback_addr(a: Any) -> bool:
    s = sval(a)
    return s.startswith("127.") or s in ("localhost", "::1", "[::1]") or "GetLoopback" in s
