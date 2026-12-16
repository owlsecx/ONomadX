from __future__ import annotations

from .audit_context import Ctx, Emitter
from .document_loading import Doc
from .shared_knowledge import NOMAD_TOKEN_RE, PEM_KEY_RE, VAULT_TOKEN_RE, file_mode, fmt_mode
from .value_helpers import mask

# ═══════════════════════════════════════════════════════════════
# SECRET SCANNING & FILE PERMISSIONS (all files)
# ═══════════════════════════════════════════════════════════════


_SECRET_RULES = {"ONX-027", "ONX-028", "ONX-060", "ONX-066", "ONX-063", "ONX-070", "ONX-012"}

def scan_secrets(doc: Doc, em: Emitter, ctx: Ctx, flagged: set) -> bool:
    found = False
    for i, ln in enumerate(doc.text.splitlines(), 1):
        if (doc.src, i) in flagged:
            found = True
            continue
        stripped = ln.strip()
        if stripped.startswith(("#", "//")) and "EXAMPLE" in stripped.upper():
            continue
        m = VAULT_TOKEN_RE.search(ln)
        if m:
            em.add("ONX-084", doc.src, i, f"{mask(m.group(1))}")
            found = True
            continue
        m2 = NOMAD_TOKEN_RE.search(ln)
        if m2 and "accessor" not in ln.lower():
            em.add("ONX-081", doc.src, i, f"{m2.group(1)} = {mask(m2.group(2))}")
            found = True
            continue
        if PEM_KEY_RE.search(ln):
            em.add("ONX-085", doc.src, i, "-----BEGIN … PRIVATE KEY----- (redacted)")
            found = True
    if found and ctx.check_perms:
        m = file_mode(doc.path)
        if m is not None and m & 0o004:
            em.add("ONX-083", doc.src, 0, f"{doc.path} mode {fmt_mode(m)}")
    return found
