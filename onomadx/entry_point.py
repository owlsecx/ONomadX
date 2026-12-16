from __future__ import annotations

import os
import sys

from .identity_constants import __website__
from .cli_non_interactive_mode import cli_main
from .colour_design_system import C, color
from .main_menu import main_menu

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════


def main() -> None:
    if len(sys.argv) == 1:
        if not sys.stdin.isatty():
            sys.exit(cli_main(["--help"]))
        try:
            main_menu()
        except KeyboardInterrupt:
            print(color(f"\n\n  [✔] Interrupted — {__website__}\n", C.GREEN))
            sys.exit(0)
        return
    try:
        sys.exit(cli_main(sys.argv[1:]))
    except KeyboardInterrupt:
        print("\n[ONomadX] interrupted", file=sys.stderr)
        sys.exit(130)
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
