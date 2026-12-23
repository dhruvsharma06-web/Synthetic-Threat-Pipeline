"""Run one bot: python -m bots <attackers|benign>.<name> --bot-id ID [--rate R --duration S --seed N --src-ip IP]"""
import importlib
import sys

from bots.common import run

if len(sys.argv) < 2 or sys.argv[1].startswith("-"):
    sys.exit(__doc__)
try:
    run(importlib.import_module(f"bots.{sys.argv[1]}"), sys.argv[2:])
except KeyboardInterrupt:  # SIGTERM or Ctrl-C; the label row is already written
    sys.exit("interrupted")
