from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .identity_constants import __author__, __edition__, __license__, __version__, __website__
from .audit_context import Ctx
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_selftest import run_demo
from .document_loading import DEFAULT_SCAN_DIRS
from .exports import _safe_name, offer_clipboard, offer_export, offer_save
from .finding_model import CATEGORIES, SEVERITIES, sev_label
from .hardened_templates import TEMPLATES, template_text
from .orchestration import audit_paths
from .rendering import render_categories, render_findings, render_result, render_score
from .rule_catalogue import RULES, rule_ids
from .rule_catalogue_output import explain_rule
from .scoring import filter_min, severity_counts
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, section, spinner_run, warn, wrap_print
from .value_helpers import sval

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if not p.exists():
        err(f"Path not found: {p}")
        return None
    return p

def _ctx_from_config(root: Optional[Path] = None) -> Ctx:
    return Ctx(root=root, check_perms=bool(CONFIG.get("check_perms", True)))

def _run_and_show(inputs: List[Path], ctx: Ctx, label: str) -> None:
    res = spinner_run(lambda: audit_paths(inputs, ctx), "auditing")
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    if not res["files"]:
        warn("No Nomad agent configs, job specs or ACL policies found.")
        hint("Expected *.hcl / *.json under /etc/nomad.d, *.nomad / *.nomad.hcl jobs, or policy files.")
        return
    _LAST["result"] = res
    _LAST["label"] = label
    render_result(res)
    offer_export(res, _safe_name(label))

def module_audit_path() -> None:
    print_header("Audit a file or directory")
    info("Agent configs (HCL/JSON), job specs (*.nomad, *.nomad.hcl, job inspect JSON) and ACL policies.")
    p = _ask_path("Path to file or directory")
    if p is None:
        return
    _run_and_show([p], _ctx_from_config(), p.name or "audit")

def module_scan_local() -> None:
    print_header("Scan this host (read-only)")
    dirs = [Path(d) for d in DEFAULT_SCAN_DIRS if Path(d).exists()]
    for d in DEFAULT_SCAN_DIRS:
        mark = color("found", C.GREEN) if Path(d).exists() else color("absent", C.DIM)
        print(f"    {d:<32} {mark}")
    if not dirs:
        warn("No standard Nomad config locations found on this host.")
        return
    _run_and_show(dirs, _ctx_from_config(), "localhost")

def module_audit_root() -> None:
    print_header("Audit an offline root / mounted image")
    info("Absolute paths in configs (TLS keys, data_dir, plugin_dir) are resolved under this root.")
    root = _ask_path("Root directory (e.g. /mnt/image)")
    if root is None or not root.is_dir():
        return
    inputs = [root / d.lstrip("/") for d in DEFAULT_SCAN_DIRS if (root / d.lstrip("/")).exists()]
    if not inputs:
        warn("No standard Nomad locations under root — walking the whole tree.")
        inputs = [root]
    _run_and_show(inputs, _ctx_from_config(root), root.name or "root")

def module_category_view() -> None:
    print_header("Category view (last audit)")
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    render_score(res)
    print()
    render_categories(res)
    keys = [k for k in CATEGORIES if k in res["score"]["categories"]]
    if not keys:
        return
    print()
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Drill into category (Enter to skip)") if keys else None
    if ch:
        k = keys[int(ch) - 1]
        sub_res = dict(res)
        sub_res["findings"] = [f for f in res["findings"] if f["category"] == k]
        sub_res["stats"] = severity_counts(sub_res["findings"])
        render_findings(sub_res)

def module_rules() -> None:
    print_header(f"Rule catalogue ({len(RULES)} rules)")
    by_cat: Dict[str, List[str]] = {}
    for rid in rule_ids():
        by_cat.setdefault(RULES[rid]["category"], []).append(rid)
    for cat_k, name in CATEGORIES.items():
        ids = by_cat.get(cat_k)
        if not ids:
            continue
        section(name)
        for rid in ids:
            r = RULES[rid]
            print(f"  {sev_label(r['severity'])} {color(rid, C.CYAN)} {r['title']} "
                  f"{color('(' + r['cwe'] + ', ' + r['attack'] + ')', C.DIM)}")

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. ONX-019)").upper()
    if rid and not rid.startswith("ONX-") and rid.isdigit():
        rid = "ONX-" + rid.zfill(3)
    txt = explain_rule(rid)
    if txt is None:
        err(f"Unknown rule '{rid}'.")
        return
    print()
    for ln in txt.splitlines():
        print("  " + ln)

def module_hardening_template() -> None:
    print_header("Hardened templates")
    keys = list(TEMPLATES)
    opts = {str(i): f"{k:<10} {TEMPLATES[k][1]}" for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    k = keys[int(ch) - 1]
    print()
    print(color(template_text(k), C.WHITE))
    names = {"server": "server.hcl", "client": "client.hcl", "job": "web.nomad.hcl", "anonymous": "anonymous.hcl"}
    offer_save(template_text(k), names.get(k, k + ".hcl"))
    offer_clipboard(template_text(k))

def module_demo() -> None:
    rc = run_demo(verbose=True)
    if rc == 0:
        hint("Run `ONomadX --demo` in CI to guard the detection engine (exit 3 on regression).")

_SETTING_HELP: Dict[str, str] = {
    "min_severity": "hide findings below: critical/high/medium/low/info", "fail_on": "CLI exit 2 threshold: none/critical/high/medium/low/info",
    "max_depth": "directory walk depth", "max_files": "maximum files per audit",
    "max_file_kb": "skip files larger than this (KB)", "check_perms": "check file/dir permissions (keys, data_dir, plugin_dir)",
    "min_secret_length": "minimum length for secret-like meta values", "max_token_ttl_h": "flag ACL token/policy TTLs above this many hours",
    "save_dir": "default export directory", "clipboard": "offer clipboard copy after export",
}

def module_settings() -> None:
    while True:
        print_header("Settings  ─  " + str(_CONFIG_FILE))
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color('[' + str(i) + ']', C.GREEN)} {k:<18} {color(sval(CONFIG.get(k)), C.CYAN):<30} "
                  f"{color(_SETTING_HELP.get(k, ''), C.DIM)}")
        print(f"  {color('[R]', C.ORANGE)} Reset to defaults")
        print(f"  {color('[B]', C.RED)} Back")
        print()
        ch = input(color("  [»] Edit setting: ", C.CYAN)).strip().upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            if confirm("Reset all settings to defaults?"):
                CONFIG.clear()
                CONFIG.update(_DEFAULT_CONFIG)
                if save_config(CONFIG):
                    ok("Defaults restored.")
            continue
        try:
            k = keys[int(ch) - 1]
        except (ValueError, IndexError):
            err("Invalid choice.")
            continue
        cur = CONFIG.get(k)
        raw = ask(f"New value for {k}", sval(cur))
        try:
            if isinstance(_DEFAULT_CONFIG[k], bool):
                val: Any = raw.strip().lower() in ("1", "true", "yes", "y", "on")
            elif isinstance(_DEFAULT_CONFIG[k], int):
                val = int(raw)
                if val < 0:
                    raise ValueError("must be >= 0")
            else:
                val = raw.strip()
            if k in ("min_severity",) and val not in SEVERITIES:
                raise ValueError("one of " + "/".join(SEVERITIES))
            if k == "fail_on" and val not in SEVERITIES + ["none"]:
                raise ValueError("one of none/" + "/".join(SEVERITIES))
            if k == "save_dir":
                val = str(Path(str(val)).expanduser())
        except ValueError as e:
            err(f"Invalid value: {e}")
            continue
        CONFIG[k] = val
        if save_config(CONFIG):
            ok(f"{k} = {sval(val)}  (saved)")

def module_about() -> None:
    print_header("About ONomadX")
    print(f"  {color('ONomadX', C.CYAN + C.BOLD)} v{__version__} — {__edition__}")
    print(f"  Author  : {color(__author__, C.CYAN)}")
    print(f"  Website : {color(__website__, C.CYAN)}")
    print(f"  License : {__license__}")
    print()
    wrap_print("Offline, read-only auditor for HashiCorp Nomad agent configs (HCL/JSON, merged per "
               "directory), job specs (HCL and `nomad job inspect` JSON) and ACL policies. Never contacts "
               "a cluster or modifies files; secrets are always masked.", indent=2, clr=C.WHITE)
    hint("Scope is Nomad only — Consul/etcd (and `consul {}` stanzas) are left to OConsulX.")
    print()
    info(f"{len(RULES)} rules across {len(set(r['category'] for r in RULES.values()))} categories, "
         f"each mapped to CWE and MITRE ATT&CK.")
    info("Exports: TXT · Markdown · JSON · CSV · SARIF 2.1.0")
    info("Exit codes: 0 ok · 1 error · 2 --fail-on threshold · 3 demo self-test failed")

_MENU_ITEMS: List[Tuple[str, str, str, str]] = [
    ("1", C.GREEN,   "Audit path",          "file or directory (agent / job / policy)"),
    ("2", C.GREEN,   "Scan local host",     "/etc/nomad.d, /opt/nomad … (read-only)"),
    ("3", C.GREEN,   "Audit offline root",  "mounted image / backup tree"),
    ("4", C.CYAN,    "Category view",       "subscores of last audit"),
    ("5", C.CYAN,    "Rule catalogue",      f"{len(RULES)} rules with CWE / ATT&CK"),
    ("6", C.CYAN,    "Explain rule",        "details + remediation"),
    ("7", C.MAGENTA, "Hardened templates",  "server / client / job / anonymous"),
    ("8", C.MAGENTA, "Demo self-test",      "built-in fixtures"),
    ("S", C.YELLOW,  "Settings",            str(_CONFIG_FILE)),
    ("A", C.BLUE,    "About",               ""),
    ("X", C.RED,     "Exit",                ""),
]

_DISPATCH: Dict[str, Any] = {
    "1": module_audit_path, "2": module_scan_local, "3": module_audit_root,
    "4": module_category_view, "5": module_rules, "6": module_explain,
    "7": module_hardening_template, "8": module_demo, "S": module_settings, "A": module_about,
}
