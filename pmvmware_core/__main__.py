"""Module runner (`python -m pmvmware_core`)."""

from __future__ import annotations

import sys

from .cli import main_combined

if __name__ == "__main__":
    raise SystemExit(main_combined(sys.argv[1:]))
