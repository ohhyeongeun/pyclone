"""Allow running pyclone via `python -m pyclone`."""

import sys

from pyclone.cli import main

if __name__ == "__main__":
    sys.exit(main())
