from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import re

from .hcl_parser import Body
from .rule_catalogue import RULES
from .value_helpers import is_dynamic, sval

# ═══════════════════════════════════════════════════════════════
# AUDIT CONTEXT & EMITTER
# ═══════════════════════════════════════════════════════════════


class Ctx:
    def __init__(self, root: Optional[Path] = None, check_perms: bool = True) -> None:
        self.root = root
        self.check_perms = check_perms

    def resolve(self, p: Any, rel_to: Optional[Path] = None) -> Optional[Path]:
        s = sval(p).strip()
        if not s or is_dynamic(s):
            return None
        pp = Path(s).expanduser()
        if pp.is_absolute():
            if self.root is not None:
                return self.root / s.lstrip("/")
            return pp
        return (rel_to / pp) if rel_to is not None else pp

def find_key_line(text: str, key: str) -> int:
    if not text or not key:
        return 0
    k = re.escape(key)
    m = re.search(r'"' + k + r'"\s*[:=\[{]', text) or re.search(r"(?m)^\s*" + k + r"\b", text) \
        or re.search(r"\b" + k + r"\b", text, re.I)
    return text.count("\n", 0, m.start()) + 1 if m else 0

class Emitter:
    def __init__(self, texts: Dict[str, str]) -> None:
        self.texts = texts
        self.out: List[Dict[str, Any]] = []

    def add(self, rid: str, src: str, line: int = 0, evidence: str = "",
            key: Optional[str] = None, detail: str = "", obj: str = "") -> None:
        r = RULES[rid]
        if not line and key:
            line = find_key_line(self.texts.get(src, ""), key)
        self.out.append({
            "rule": rid, "severity": r["severity"], "category": r["category"],
            "title": r["title"], "file": src, "line": int(line or 0),
            "object": obj, "evidence": evidence, "detail": detail,
            "cwe": r["cwe"], "attack": r["attack"], "attack_name": r["attack_name"],
            "remediation": r["remediation"],
        })

    def at(self, rid: str, body: Body, key: str, evidence: str = "", detail: str = "",
           obj: str = "") -> None:
        src, line = body.loc(key)
        self.add(rid, src, line, evidence, key=key, detail=detail, obj=obj)
