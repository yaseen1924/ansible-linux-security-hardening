"""Module entrypoint for `python -m ansible_audit`."""

import sys

from ansible_audit.cli import main

if __name__ == "__main__":
    sys.exit(main())
