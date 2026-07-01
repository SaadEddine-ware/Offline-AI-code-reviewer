#!/usr/bin/env python3
"""Legacy entry point — imports from the package.

This file is kept for backward compatibility. The recommended way to use
this tool is via the installed `review` command or the package API.
"""
import sys
import os

# Add src to path for development
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from offline_code_reviewer.cli import main

if __name__ == "__main__":
    sys.exit(main())
