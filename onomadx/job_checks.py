from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .audit_context import Emitter
from .config import CONFIG
from .document_loading import Doc
from .hcl_parser import Body, body_to_dict, sub, subs
from .shared_knowledge import CURL_SH_RE, DANGEROUS_CAPS, JDWP_RE, SECRET_KEY_RE, TEMPLATE_SECRET_RE, path_is_sensitive, path_is_socket
from .value_helpers import all_dicts, as_list, first_dict, is_dynamic, mask, sval, truthy

# ═══════════════════════════════════════════════════════════════
# JOB SPEC CHECKS
# ═══════════════════════════════════════════════════════════════


def _image_ref(img: str) -> Tuple[str, str, str]:
    """Split an image reference into (name, tag, digest)."""
    digest = ""
    if "@" in img:
        img, digest = img.split("@", 1)
    last = img.rsplit("/", 1)[-1]
    tag = last.rsplit(":", 1)[1] if ":" in last else ""
    name = img[: len(img) - len(tag) - 1] if tag else img
    return name, tag, digest

def _check_meta(body: Body, em: Emitter, obj: str) -> None:
    meta = body.get("meta")
    mb = sub(body, "meta")
    mm = meta if isinstance(meta, dict) else (mb.attrs if mb is not None else {})
    min_len = int(CONFIG.get("min_secret_length", 8))
    for k, v in mm.items():
        s = sval(v)
        if SECRET_KEY_RE.search(str(k)) and len(s) >= min_len and not is_dynamic(s):
            src = body.loc("meta")[0] if isinstance(meta, dict) else (mb.src if mb else body.src)
            em.add("ONX-070", src, 0, f"meta {k} = {mask(s)}", key=str(k), obj=obj)

def _mount_list(cfg: Dict[str, Any]) -> List[Tuple[str, bool, str]]:
    """Return (host_source, readonly, display) for docker volumes + mounts."""
    out: List[Tuple[str, bool, str]] = []
    for v in as_list(cfg.get("volumes")):
        s = sval(v)
        parts = s.split(":")
        src = parts[0]
        ro = len(parts) > 2 and "ro" in parts[2].split(",")
        if src.startswith("/") or src.startswith("."):
            out.append((src, ro, s))
    for key in ("mount", "mounts"):
        for m in all_dicts(cfg.get(key)):
            typ = sval(m.get("type") or "volume")
            src = sval(m.get("source") or m.get("src"))
            ro = truthy(m.get("readonly") or m.get("read_only"))
            if typ == "bind" or src.startswith("/"):
                out.append((src, ro, f"{typ}:{src}->{sval(m.get('target') or m.get('dst'))}"))
    return out

def check_task(tb: Body, tname: str, em: Emitter) -> None:
    driver = sval(tb.get("driver")).lower()
    c = sub(tb, "config")
    cfg = body_to_dict(c) if c is not None else {}
    csrc = c.src if c is not None else tb.src
    obj = tname

    def cat(rid: str, key: str, ev: str) -> None:
        line = c.loc(key)[1] if c is not None else 0
        em.add(rid, csrc, line, ev, key=key, obj=obj)

    if driver == "raw_exec":
        em.at("ONX-057", tb, "driver", 'driver = "raw_exec"', obj=obj)
    user = sval(tb.get("user") or cfg.get("user"))
    if user in ("root", "0", "0:0") or (driver == "raw_exec" and not user):
        em.at("ONX-056", tb, "user" if user else "driver",
              f"user = {user}" if user else "raw_exec without user (runs as agent user)", obj=obj)

    if truthy(cfg.get("privileged")):
        cat("ONX-041", "privileged", "privileged = true")
    for key, rid in (("network_mode", "ONX-042"), ("pid_mode", "ONX-043"), ("ipc_mode", "ONX-044"),
                     ("userns_mode", "ONX-053"), ("uts_mode", "ONX-054")):
        if sval(cfg.get(key)).lower() == "host":
            cat(rid, key, f'{key} = "host"')

    for src, ro, disp in _mount_list(cfg):
        if path_is_socket(src):
            cat("ONX-045", "volumes" if "volumes" in cfg else "mount", disp)
        elif path_is_sensitive(src):
            cat("ONX-046", "volumes" if "volumes" in cfg else "mount",
                disp + (" (ro)" if ro else " (rw)"))

    caps = [sval(x).upper().replace("CAP_", "") for x in as_list(cfg.get("cap_add"))]
    bad = sorted({x for x in caps if x in DANGEROUS_CAPS})
    if bad:
        cat("ONX-051", "cap_add", "cap_add = " + ", ".join(bad))
    for so in as_list(cfg.get("security_opt")):
        s = sval(so).lower().replace(":", "=")
        if "unconfined" in s or s in ("label=disable", "no-new-privileges=false"):
            cat("ONX-052", "security_opt", f"security_opt {sval(so)}")
    if cfg.get("devices"):
        devs = [sval(first_dict(d).get("host_path") if isinstance(d, dict) else d)
                for d in as_list(cfg.get("devices"))]
        cat("ONX-055", "devices", "devices: " + ", ".join(devs[:4]))
    sysctl = first_dict(cfg.get("sysctl"))
    if sysctl:
        cat("ONX-074", "sysctl", "sysctl: " + ", ".join(list(sysctl)[:4]))

    if driver in ("docker", "podman", "containerd-driver", "containerd"):
        img = sval(cfg.get("image"))
        if img and not is_dynamic(img):
            _n, tag, digest = _image_ref(img)
            if not digest and (tag in ("", "latest")):
                cat("ONX-047", "image", f"image = {img}")
            elif not digest:
                cat("ONX-048", "image", f"image = {img}")
        if driver == "docker" and not truthy(cfg.get("readonly_rootfs")):
            cat("ONX-065", "readonly_rootfs" if "readonly_rootfs" in cfg else "image",
                f"readonly_rootfs = {sval(cfg.get('readonly_rootfs')) or 'unset (false)'}")
        for au in all_dicts(cfg.get("auth")):
            pw = au.get("password")
            if sval(pw) and not is_dynamic(pw):
                cat("ONX-066", "password", f"auth.password = {mask(pw)}")
        lg = first_dict(cfg.get("logging"))
        if sval(lg.get("type")).lower() == "none" or sval(lg.get("driver")).lower() == "none":
            cat("ONX-068", "logging", "logging type = none")

    cmdline = " ".join([sval(cfg.get("command"))] + [sval(a) for a in as_list(cfg.get("args"))]
                       + [sval(cfg.get("entrypoint"))])
    if CURL_SH_RE.search(cmdline):
        cat("ONX-073", "args" if "args" in cfg else "command", CURL_SH_RE.search(cmdline).group(0)[:80])
    jvm = " ".join(sval(x) for x in as_list(cfg.get("jvm_options"))) + " " + cmdline
    if JDWP_RE.search(jvm):
        cat("ONX-072", "jvm_options" if "jvm_options" in cfg else "args", JDWP_RE.search(jvm).group(0))

    # resources
    res = sub(tb, "resources")
    if res is None:
        em.add("ONX-049", tb.src, 0, f"task {tname} has no resources stanza", key=tname, obj=obj)
    elif res.get("memory") is None and res.get("memory_max") is None:
        em.add("ONX-050", res.src, 0, "resources without memory", key="resources", obj=obj)

    # env
    env = tb.get("env")
    eb = sub(tb, "env")
    emap = env if isinstance(env, dict) else (eb.attrs if eb is not None else {})
    for k, v in emap.items():
        s = sval(v)
        if SECRET_KEY_RE.search(str(k)) and len(s) >= 4 and not is_dynamic(s):
            src = tb.loc("env")[0] if isinstance(env, dict) else (eb.src if eb else tb.src)
            line = eb.loc(k)[1] if eb is not None else 0
            em.add("ONX-060", src, line, f"env {k} = {mask(s)}", key=str(k), obj=obj)

    # templates
    for blk in subs(tb, "template"):
        t = blk.body
        data = sval(t.get("data")) + " " + sval(t.get("source"))
        dest = sval(t.get("destination"))
        if not TEMPLATE_SECRET_RE.search(data):
            continue
        perms = sval(t.get("perms") or "0644").strip()
        try:
            pm = int(perms, 8)
        except ValueError:
            pm = 0o644
        line = t.loc("destination")[1] or blk.line
        if pm & 0o004:
            em.add("ONX-058", t.src, line, f"destination = {dest}, perms = {perms or '0644 (default)'}",
                   key="destination", obj=obj)
        dnorm = dest.lstrip("./")
        if not (dnorm.startswith("secrets/") or "NOMAD_SECRETS_DIR" in dest):
            em.add("ONX-059", t.src, line, f"destination = {dest}", key="destination", obj=obj)

    # artifacts
    for blk in subs(tb, "artifact"):
        a = blk.body
        srcu = sval(a.get("source"))
        opts = a.get("options")
        ob = sub(a, "options")
        omap = opts if isinstance(opts, dict) else (ob.attrs if ob is not None else {})
        line = a.loc("source")[1] or blk.line
        low = srcu.lower()
        if low.startswith("http://") or "::http://" in low:
            em.add("ONX-061", a.src, line, f"source = {srcu}", key="source", obj=obj)
        is_git = low.startswith(("git::", "git@", "github.com", "bitbucket.org")) or ".git" in low
        has_sum = "checksum" in omap or "checksum=" in low
        if not is_git and not has_sum and ("://" in low or "::" in low):
            em.add("ONX-062", a.src, line, f"source = {srcu}", key="source", obj=obj)
        if sval(omap.get("sshkey")):
            em.add("ONX-063", a.src, line, f"options.sshkey = {mask(omap.get('sshkey'))}",
                   key="sshkey", obj=obj)

    # vault
    vb = sub(tb, "vault")
    if vb is not None:
        pols = [sval(p).lower() for p in as_list(vb.get("policies"))]
        bad_p = [p for p in pols if p in ("root", "*", "admin", "management", "superuser")]
        if bad_p:
            em.at("ONX-064", vb, "policies", "vault policies = " + ", ".join(bad_p), obj=obj)

    ib = sub(tb, "identity")
    if ib is not None and truthy(ib.get("env")):
        em.at("ONX-071", ib, "env", "identity { env = true }", obj=obj)
    _check_meta(tb, em, obj)

def check_job(doc: Doc, em: Emitter) -> None:
    if doc.body is None:
        return
    for jblk in subs(doc.body, "job"):
        jb = jblk.body
        jname = jblk.label or doc.path.stem
        _check_meta(jb, em, "job." + jname)
        groups = subs(jb, "group")
        # top-level tasks (legacy single-task jobs)
        for tblk in subs(jb, "task"):
            check_task(tblk.body, f"{jname}/{tblk.label}", em)
        for gblk in groups:
            gb = gblk.body
            gname = f"{jname}/{gblk.label}"
            _check_meta(gb, em, gname)
            for nblk in subs(gb, "network"):
                nb = nblk.body
                if sval(nb.get("mode")).lower() == "host":
                    em.at("ONX-069", nb, "mode", 'network { mode = "host" }', obj=gname)
                for pblk in subs(nb, "port"):
                    st = pblk.body.get("static")
                    if isinstance(st, int) and not isinstance(st, bool) and 0 < st < 1024:
                        em.at("ONX-067", pblk.body, "static", f'port "{pblk.label}" static = {st}', obj=gname)
            for tblk in subs(gb, "task"):
                check_task(tblk.body, f"{gname}/{tblk.label}", em)
