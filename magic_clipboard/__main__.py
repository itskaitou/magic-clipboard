"""Allow running `python3 -m magic_clipboard`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
