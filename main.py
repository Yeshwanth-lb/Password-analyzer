"""Root-level entrypoint so Vercel auto-detects the FastAPI application.

Vercel scans supported entrypoint filenames (``main.py`` at the repository
root among them) for an ``app`` variable. The real application lives in
``backend/main.py``; local development is unaffected:

    uvicorn backend.main:app --port 8000
"""

from backend.main import app

__all__ = ["app"]
