from __future__ import annotations

import os
import sys

# Ensure root directory is on sys.path so app modules can be imported
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from app.main import app  # noqa: E402

# Vercel looks for the `app` instance
app = app
