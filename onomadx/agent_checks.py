from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Tuple
import base64

from .audit_context import Ctx, Emitter
from .config import CONFIG
from .document_loading import Doc
from .hcl_parser import Body, merge_bodies, sub, subs
from .shared_knowledge import DANGEROUS_CAPS, WEAK_CIPHER_MARKERS, file_mode, fmt_mode, path_is_sensitive, path_is_socket
from .value_helpers import as_list, duration_hours, explicit_false, is_dynamic, is_loopback_addr, is_wildcard_addr, mask, sval, truthy

# ═══════════════════════════════════════════════════════════════
# AGENT CONFIG CHECKS
# ═══════════════════════════════════════════════════════════════


def _addr_public(A: Body) -> Tuple[bool, str]:
    addrs = sub(A, "addresses")
    http_addr = addrs.get("http") if addrs else None
    bind = A.get("bind_addr")
    eff = http_addr if http_addr is not None else bind
    if eff is None:
        # Nomad default bind_addr is 0.0.0.0
        return True, "0.0.0.0 (default bind_addr)"
    return (not is_loopback_addr(eff)), sval(eff)

def check_agent_tls(A: Body, em: Emitter, first: str, ctx: Ctx) -> None:
    tls = sub(A, "tls")
    if tls is None:
        em.add("ONX-003", first, 0, "tls stanza missing (default: http=false, rpc=false)")
        return
    http_on = truthy(tls.get("http"))
    rpc_on = truthy(tls.get("rpc"))
    if not http_on:
        em.at("ONX-004", tls, "http", f"tls.http = {sval(tls.get('http')) or 'unset (false)'}")
    if not rpc_on:
        em.at("ONX-005", tls, "rpc", f"tls.rpc = {sval(tls.get('rpc')) or 'unset (false)'}")
    if not (http_on or rpc_on):
        return
    if not truthy(tls.get("verify_server_hostname")):
        em.at("ONX-006", tls, "verify_server_hostname",
              f"verify_server_hostname = {sval(tls.get('verify_server_hostname')) or 'unset (false)'}")
    if http_on and not truthy(tls.get("verify_https_client")):
        em.at("ONX-007", tls, "verify_https_client",
              f"verify_https_client = {sval(tls.get('verify_https_client')) or 'unset (false)'}")
    missing = [k for k in ("ca_file", "cert_file", "key_file") if not sval(tls.get(k))]
    if missing:
        em.add("ONX-008", tls.src, 0, "missing: " + ", ".join(missing), key="tls")
    mv = sval(tls.get("tls_min_version")).lower()
    if mv in ("tls10", "tls11", "tls1.0", "tls1.1"):
        em.at("ONX-009", tls, "tls_min_version", f"tls_min_version = {mv}")
    ciphers = sval(tls.get("tls_cipher_suites"))
    weak = [c for c in as_list(ciphers) if any(w in sval(c).upper() for w in WEAK_CIPHER_MARKERS)]
    if weak:
        em.at("ONX-010", tls, "tls_cipher_suites", "weak: " + ", ".join(sval(w) for w in weak[:4]))
    if truthy(tls.get("rpc_upgrade_mode")):
        em.at("ONX-037", tls, "rpc_upgrade_mode", "rpc_upgrade_mode = true")
    if ctx.check_perms:
        for k in ("key_file", "cert_file", "ca_file"):
            src, _ln = tls.loc(k)
            rp = ctx.resolve(tls.get(k), Path(src).parent if src else None)
            m = file_mode(rp)
            if m is None:
                continue
            if k == "key_file" and m & 0o077:
                em.at("ONX-082", tls, k, f"{rp} mode {fmt_mode(m)}")
            elif k != "key_file" and m & 0o002:
                em.at("ONX-088", tls, k, f"{rp} mode {fmt_mode(m)}")

def check_agent_server(A: Body, srv: Body, em: Emitter, is_client: bool) -> None:
    enc = srv.get("encrypt")
    if not sval(enc):
        em.add("ONX-011", srv.src, srv.loc("enabled")[1], "server.encrypt not set", key="server")
    elif not is_dynamic(enc):
        try:
            raw = base64.b64decode(sval(enc), validate=True)
            if len(raw) not in (16, 24, 32):
                em.at("ONX-012", srv, "encrypt", f"decoded key length {len(raw)} bytes ({mask(enc)})")
        except ValueError:
            em.at("ONX-012", srv, "encrypt", f"not valid base64 ({mask(enc)})")
    be = srv.get("bootstrap_expect")
    if isinstance(be, int) and not isinstance(be, bool) and (be == 1 or be % 2 == 0):
        em.at("ONX-035", srv, "bootstrap_expect", f"bootstrap_expect = {be}")
    if is_client:
        em.at("ONX-092", srv, "enabled", "server.enabled = true and client.enabled = true")
    if A.get("audit") is None and sub(A, "audit") is None:
        em.add("ONX-034", srv.src, 0, "no audit stanza", key="server")

def check_agent_plugins(A: Body, cli: Optional[Body], em: Emitter) -> None:
    for blk in subs(A, "plugin"):
        name = blk.label
        cfg = sub(blk.body, "config")
        if cfg is None:
            continue
        if name == "raw_exec" and truthy(cfg.get("enabled")):
            em.at("ONX-018", cfg, "enabled", 'plugin "raw_exec" { config { enabled = true } }',
                  obj="plugin.raw_exec")
        if name == "exec" and truthy(cfg.get("no_pivot_root")):
            em.at("ONX-091", cfg, "no_pivot_root", "no_pivot_root = true", obj="plugin.exec")
        if name in ("docker", "podman"):
            if truthy(cfg.get("allow_privileged")):
                em.at("ONX-019", cfg, "allow_privileged", "allow_privileged = true", obj="plugin." + name)
            caps = [sval(c).upper().replace("CAP_", "") for c in as_list(cfg.get("allow_caps"))]
            bad = sorted({c for c in caps if c in DANGEROUS_CAPS})
            if bad:
                em.at("ONX-020", cfg, "allow_caps", "allow_caps includes " + ", ".join(bad),
                      obj="plugin." + name)
            vols = sub(cfg, "volumes")
            if vols is not None and truthy(vols.get("enabled")):
                em.at("ONX-021", vols, "enabled", "volumes { enabled = true }", obj="plugin." + name)
            ep = sval(cfg.get("endpoint"))
            if ep.startswith("tcp://") or ep.startswith("http://"):
                tls_b = sub(cfg, "tls")
                if tls_b is None:
                    em.at("ONX-022", cfg, "endpoint", f"endpoint = {ep}", obj="plugin." + name)
            auth = sub(cfg, "auth")
            if auth is not None and sval(auth.get("password")) and not is_dynamic(auth.get("password")):
                em.at("ONX-066", auth, "password", f"password = {mask(auth.get('password'))}",
                      obj="plugin." + name)
    if cli is not None:
        opts = sub(cli, "options")
        if opts is not None:
            legacy = {"driver.raw_exec.enable": "ONX-018", "docker.privileged.enabled": "ONX-019",
                      "docker.volumes.enabled": "ONX-021"}
            for k, v in opts.attrs.items():
                if k in legacy and truthy(v):
                    em.at(legacy[k], opts, k, f'options "{k}" = "{sval(v)}"', obj="client.options")
                if k == "docker.caps.whitelist":
                    bad = sorted({sval(c).upper() for c in as_list(v) if sval(c).upper() in DANGEROUS_CAPS})
                    if bad:
                        em.at("ONX-020", opts, k, "caps.whitelist includes " + ", ".join(bad), obj="client.options")

def check_agent_client(A: Body, cli: Body, em: Emitter) -> None:
    for blk in subs(cli, "host_volume"):
        hv = blk.body
        p = sval(hv.get("path"))
        if not p:
            continue
        name = "host_volume." + blk.label
        if path_is_socket(p):
            em.at("ONX-024", hv, "path", f'host_volume "{blk.label}" path = {p}', obj=name)
        elif path_is_sensitive(p) and not truthy(hv.get("read_only")):
            em.at("ONX-023", hv, "path",
                  f'host_volume "{blk.label}" path = {p}, read_only = {sval(hv.get("read_only")) or "unset (false)"}',
                  obj=name)
    if not truthy(cli.get("disable_remote_exec")):
        em.add("ONX-036", cli.src, cli.loc("enabled")[1], "disable_remote_exec not set (default false)",
               key="client")

def check_agent_vault(A: Body, em: Emitter, is_server: bool) -> None:
    v = sub(A, "vault")
    if v is None:
        return
    enabled = truthy(v.get("enabled"))
    tok = v.get("token")
    if sval(tok) and not is_dynamic(tok):
        em.at("ONX-028", v, "token", f"vault.token = {mask(tok)}", obj="vault")
    if not enabled:
        return
    addr = sval(v.get("address"))
    if addr.startswith("http://"):
        em.at("ONX-029", v, "address", f"vault.address = {addr}", obj="vault")
    if truthy(v.get("tls_skip_verify")):
        em.at("ONX-030", v, "tls_skip_verify", "tls_skip_verify = true", obj="vault")
    legacy = sval(tok) or v.get("create_from_role") is not None or v.get("allow_unauthenticated") is not None
    if is_server and legacy and not explicit_false(v.get("allow_unauthenticated")):
        em.at("ONX-031", v, "allow_unauthenticated",
              f"allow_unauthenticated = {sval(v.get('allow_unauthenticated')) or 'unset (true)'}", obj="vault")

def check_agent_dirs(A: Body, em: Emitter, ctx: Ctx) -> None:
    for key, rid_ww in (("data_dir", "ONX-025"), ("plugin_dir", "ONX-087")):
        val = sval(A.get(key))
        if not val:
            continue
        if key == "data_dir" and (val == "/tmp" or val.startswith("/tmp/") or val.startswith("/var/tmp")):
            em.at("ONX-026", A, key, f"data_dir = {val}")
        if ctx.check_perms:
            src, _ln = A.loc(key)
            rp = ctx.resolve(val, Path(src).parent if src else None)
            m = file_mode(rp)
            if m is not None and m & 0o002:
                em.at(rid_ww, A, key, f"{rp} mode {fmt_mode(m)}")

def check_agent_logging(A: Body, em: Emitter, first: str) -> None:
    if truthy(A.get("enable_debug")):
        em.at("ONX-015", A, "enable_debug", "enable_debug = true")
    lvl = sval(A.get("log_level")).upper()
    if lvl in ("DEBUG", "TRACE"):
        em.at("ONX-033", A, "log_level", f"log_level = {lvl}")
    if not truthy(A.get("enable_syslog")) and not sval(A.get("log_file")):
        em.add("ONX-032", first, 0, "enable_syslog unset/false and no log_file")

def check_agent_limits(A: Body, em: Emitter) -> None:
    lim = sub(A, "limits")
    if lim is None:
        return
    for key, rid in (("http_max_conns_per_client", "ONX-038"), ("rpc_max_conns_per_client", "ONX-039")):
        v = lim.get(key)
        if v is not None and sval(v) == "0":
            em.at(rid, lim, key, f"{key} = 0")

def check_agent(docs: List[Doc], em: Emitter, ctx: Ctx) -> None:
    """Audit a set of agent config files that Nomad would merge (same directory)."""
    bodies = [d.body for d in docs if d.body is not None]
    if not bodies:
        return
    A = merge_bodies(bodies)
    first = docs[0].src
    srv = sub(A, "server")
    cli = sub(A, "client")
    is_server = srv is not None and truthy(srv.get("enabled"))
    is_client = cli is not None and truthy(cli.get("enabled"))

    # ACL
    acl = sub(A, "acl")
    acl_on = acl is not None and truthy(acl.get("enabled"))
    if acl is None:
        em.add("ONX-001", first, 0, "acl stanza missing (default: disabled)")
    elif not acl_on:
        em.at("ONX-001", acl, "enabled", f"acl.enabled = {sval(acl.get('enabled')) or 'unset (false)'}")
    if acl is not None:
        max_h = float(CONFIG.get("max_token_ttl_h", 24))
        for k in ("token_ttl", "policy_ttl", "role_ttl"):
            h = duration_hours(acl.get(k))
            if h is not None and h > max_h:
                em.at("ONX-002", acl, k, f"acl.{k} = {sval(acl.get(k))}")
        rt = acl.get("replication_token")
        if sval(rt) and not is_dynamic(rt):
            em.at("ONX-027", acl, "replication_token", f"replication_token = {mask(rt)}")
    if srv is not None:
        rt2 = srv.get("replication_token")
        if sval(rt2) and not is_dynamic(rt2):
            em.at("ONX-027", srv, "replication_token", f"server.replication_token = {mask(rt2)}")

    check_agent_tls(A, em, first, ctx)
    if is_server:
        check_agent_server(A, srv, em, is_client)  # type: ignore[arg-type]

    # Network exposure
    bind = A.get("bind_addr")
    if bind is not None and is_wildcard_addr(bind):
        em.at("ONX-013", A, "bind_addr", f"bind_addr = {sval(bind)}")
    addrs = sub(A, "addresses")
    if addrs is not None and is_wildcard_addr(addrs.get("http")):
        em.at("ONX-014", addrs, "http", f"addresses.http = {sval(addrs.get('http'))}")
    hdrs = A.get("http_api_response_headers")
    hb = sub(A, "http_api_response_headers")
    hmap = hdrs if isinstance(hdrs, dict) else (hb.attrs if hb is not None else {})
    for hk, hv in hmap.items():
        if hk.lower() == "access-control-allow-origin" and sval(hv).strip() == "*":
            em.add("ONX-040", A.loc("http_api_response_headers")[0] if isinstance(hdrs, dict) else hb.src,
                   0, f"{hk}: *", key=hk)

    # UI
    if is_server:
        ui = sub(A, "ui")
        ui_on = ui is None or ui.get("enabled") is None or truthy(ui.get("enabled"))
        if ui_on:
            ui_src = ui.src if ui is not None else first
            if not acl_on:
                em.add("ONX-016", ui_src, ui.loc("enabled")[1] if ui is not None else 0,
                       "ui enabled (default) and ACLs disabled", key="ui")
            public, eff = _addr_public(A)
            tls = sub(A, "tls")
            if public and not (tls is not None and truthy(tls.get("http"))):
                em.add("ONX-017", ui_src, ui.loc("enabled")[1] if ui is not None else 0,
                       f"HTTP on {eff} without tls.http", key="ui")

    check_agent_plugins(A, cli, em)
    if is_client and cli is not None:
        check_agent_client(A, cli, em)
    elif cli is not None:
        for blk in subs(cli, "host_volume"):
            p = sval(blk.body.get("path"))
            if p and path_is_socket(p):
                em.at("ONX-024", blk.body, "path", f'host_volume "{blk.label}" path = {p}')
    check_agent_vault(A, em, is_server)
    check_agent_dirs(A, em, ctx)
    check_agent_logging(A, em, first)
    check_agent_limits(A, em)
