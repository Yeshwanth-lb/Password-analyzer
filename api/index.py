"""Vercel serverless entry point for the FastAPI application.

Vercel's Python runtime imports this module and looks for an ``app``
variable exposing an ASGI application.
"""

import sys
from pathlib import Path

# Ensure the repository root is importable when the function bundle runs
# from inside the ``api`` directory.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.main import app  # noqa: E402
