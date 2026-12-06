#!/usr/bin/env python3
"""Repo entry point: python3 phpwn.py <command> ..."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from phpwn.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
