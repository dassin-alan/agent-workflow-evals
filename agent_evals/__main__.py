"""Module entrypoint for `python -m agent_evals`."""

from __future__ import annotations

import sys

from agent_evals.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
