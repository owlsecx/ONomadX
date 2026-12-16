from __future__ import annotations

from pathlib import Path
from typing import List, Optional
import argparse
import sys

from .identity_constants import __edition__, __version__, __website__
from .audit_context import Ctx
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .demo_selftest import run_demo
from .document_loading import DEFAULT_SCAN_DIRS
from .exports import EXPORTERS
from .finding_model import SEVERITIES
from .hardened_templates import TEMPLATES, template_text
from .orchestration import audit_paths
from .rendering import render_result
from .rule_catalogue_output import _list_rules_text, explain_rule
from .scoring import fail_threshold_hit, filter_min

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  ONomadX /etc/nomad.d                              audit agent configs (files merged per dir)
  ONomadX jobs/ web.nomad.hcl job.json              audit job specs (HCL or `nomad job inspect` JSON)
  ONomadX policies/anonymous.hcl                    audit ACL policies
  ONomadX --scan                                    discover standard locations on this host
  ONomadX --root /mnt/image                         audit an offline image (paths resolved in root)
  ONomadX /etc/nomad.d --sarif -o onomadx.sarif --min-severity medium --fail-on high
  ONomadX --list-rules --format md
  ONomadX --explain ONX-019
  ONomadX --template server > server.hcl
  ONomadX --demo                                    self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if not out or out == "-":
        sys.stdout.write(text)
        return 0
    try:
        p = Path(out).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        print(f"[ONomadX] wrote {p} ({p.stat().st_size:,} bytes)", file=sys.stderr)
        return 0
    except OSError as e:
        print(f"[ONomadX] cannot write {out}: {e}", file=sys.stderr)
        return 1

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ONomadX",
        description=f"ONomadX v{__version__} — offline, read-only HashiCorp Nomad security auditor ({__website__})",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("paths", nargs="*", help="files or directories to audit")
    p.add_argument("--root", help="offline root: resolve absolute paths in configs under this directory")
    p.add_argument("--scan", action="store_true", help="audit standard Nomad locations on this host (or under --root)")
    p.add_argument("--format", choices=list(EXPORTERS), help="output format (default: coloured terminal report)")
    for f in EXPORTERS:
        p.add_argument("--" + f, dest="format", action="store_const", const=f, help=f"shortcut for --format {f}")
    p.add_argument("-o", "--output", help="write report to file (format inferred from extension)")
    p.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this severity")
    p.add_argument("--fail-on", choices=SEVERITIES + ["none"], help="exit 2 if a finding at/above this severity exists")
    p.add_argument("--no-perms", action="store_true", help="skip file permission checks")
    p.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    p.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. ONX-019)")
    p.add_argument("--template", choices=list(TEMPLATES), help="print a hardened template")
    p.add_argument("--demo", action="store_true", help="run the built-in self-test (exit 3 on missed detection)")
    p.add_argument("-q", "--quiet", action="store_true", help="terminal report without remediation text")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    p.add_argument("--version", action="version", version=f"ONomadX {__version__} — {__edition__}")
    return p

def cli_main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.no_color:
        set_no_color(True)
    fmt = args.format
    if not fmt and args.output:
        ext = Path(args.output).suffix.lower().lstrip(".")
        fmt = {"txt": "txt", "md": "md", "markdown": "md", "json": "json", "csv": "csv",
               "sarif": "sarif"}.get(ext, "txt")

    if args.list_rules:
        return _emit(_list_rules_text(fmt or "txt"), args.output)
    if args.explain:
        rid = args.explain.upper()
        if rid.isdigit():
            rid = "ONX-" + rid.zfill(3)
        txt = explain_rule(rid)
        if txt is None:
            print(f"[ONomadX] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    root = Path(args.root).expanduser() if args.root else None
    if root is not None and not root.is_dir():
        print(f"[ONomadX] --root is not a directory: {root}", file=sys.stderr)
        return 1
    inputs: List[Path] = [Path(p).expanduser() for p in args.paths]
    missing = [str(p) for p in inputs if not p.exists()]
    if missing:
        print(f"[ONomadX] path not found: {', '.join(missing)}", file=sys.stderr)
        return 1
    if args.scan or (root is not None and not inputs):
        base = root if root is not None else Path("/")
        found = [base / d.lstrip("/") for d in DEFAULT_SCAN_DIRS if (base / d.lstrip("/")).exists()]
        if not found and root is not None:
            found = [root]
        inputs.extend(found)
    if not inputs:
        build_parser().print_help()
        return 1

    ctx = Ctx(root=root, check_perms=not args.no_perms and bool(CONFIG.get("check_perms", True)))
    res = audit_paths(inputs, ctx)
    res = filter_min(res, args.min_severity or CONFIG.get("min_severity", "info"))
    if not res["files"]:
        print("[ONomadX] no Nomad agent configs, job specs or ACL policies found", file=sys.stderr)
        return 1
    if fmt:
        rc = _emit(EXPORTERS[fmt][0](res), args.output)
        if rc:
            return rc
    else:
        render_result(res, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_threshold_hit(res, fail_on):
        print(f"[ONomadX] fail-on threshold '{fail_on}' reached "
              f"(score {res['score']['score']}, grade {res['score']['grade']})", file=sys.stderr)
        return 2
    return 0
