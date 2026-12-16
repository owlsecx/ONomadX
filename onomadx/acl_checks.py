from __future__ import annotations

from typing import List

from .audit_context import Emitter
from .document_loading import Doc
from .hcl_parser import subs
from .value_helpers import as_list, sval

# ═══════════════════════════════════════════════════════════════
# ACL POLICY CHECKS
# ═══════════════════════════════════════════════════════════════


WRITE_CAPS = {"submit-job", "dispatch-job", "alloc-exec", "alloc-node-exec", "alloc-lifecycle",
              "csi-write-volume", "csi-register-plugin", "scale-job", "submit-recommendation",
              "host-volume-write", "host-volume-register", "sentinel-override", "parse-job"}
EXEC_CAPS = {"alloc-exec", "alloc-node-exec", "alloc-lifecycle"}

def check_policy(doc: Doc, em: Emitter) -> None:
    if doc.body is None:
        return
    pname = (doc.name or doc.path.stem).lower()
    anonymous = "anonymous" in pname or "anonymous" in doc.path.name.lower()
    any_write = False
    write_ev: List[str] = []
    for blk in doc.body.blocks:
        b = blk.body
        pol = sval(b.get("policy")).lower()
        caps = {sval(c).lower() for c in as_list(b.get("capabilities"))}
        label = blk.label or ""
        desc = blk.type + (f' "{label}"' if label else "")
        is_write = pol in ("write", "scale") or bool(caps & WRITE_CAPS)
        if blk.type in ("node", "agent", "operator", "plugin", "quota", "node_pool") and pol == "write":
            is_write = True
        if is_write:
            any_write = True
            write_ev.append(f"{desc} policy={pol or '-'} caps={','.join(sorted(caps & WRITE_CAPS)) or '-'}")
        if blk.type == "namespace":
            if label == "*" and pol == "write":
                em.at("ONX-076", b, "policy", f'namespace "*" {{ policy = "write" }}', obj=pname)
            if caps & EXEC_CAPS and (label in ("*", "") or anonymous or pol == "write"):
                em.at("ONX-077", b, "capabilities", f'{desc} capabilities: ' + ", ".join(sorted(caps & EXEC_CAPS)),
                      obj=pname)
            if anonymous and label == "*" and (pol in ("read", "write") or "read-job" in caps or "list-jobs" in caps) \
                    and not is_write:
                em.at("ONX-089", b, "policy" if b.has("policy") else "capabilities",
                      f'anonymous namespace "*" policy = {pol or ",".join(sorted(caps))}', obj=pname)
            for vblk in subs(b, "variables"):
                for pth in subs(vblk.body, "path"):
                    vcaps = {sval(c).lower() for c in as_list(pth.body.get("capabilities"))}
                    if pth.label in ("*", "") and vcaps & {"write", "destroy"}:
                        em.at("ONX-090", pth.body, "capabilities",
                              f'variables path "{pth.label}" capabilities = ' + ", ".join(sorted(vcaps)),
                              obj=pname)
                        any_write = True
        if blk.type in ("node", "agent", "operator") and pol == "write":
            em.at("ONX-078", b, "policy", f'{blk.type} {{ policy = "write" }}', obj=pname)
        if blk.type == "host_volume" and label == "*" and (pol == "write" or "mount-readwrite" in caps):
            em.at("ONX-079", b, "policy" if b.has("policy") else "capabilities",
                  f'host_volume "*" {pol or ",".join(sorted(caps))}', obj=pname)
        if blk.type == "quota" and pol == "write":
            em.at("ONX-080", b, "policy", 'quota { policy = "write" }', obj=pname)
    if anonymous and any_write:
        em.add("ONX-075", doc.src, doc.body.blocks[0].line if doc.body.blocks else 0,
               "; ".join(write_ev[:3]) or "variables write", obj=pname)
