"""Application configuration.

Everything runs locally: no external services, no API keys, no database.
"""

from __future__ import annotations

import os

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

HOST = os.environ.get("PSA_HOST", "127.0.0.1")
PORT = int(os.environ.get("PSA_PORT", "8000"))

# Hard limits on accepted input.
MAX_PASSWORD_LENGTH = 1024

# Password generator bounds.
MIN_GENERATOR_LENGTH = 8
MAX_GENERATOR_LENGTH = 128
DEFAULT_GENERATOR_LENGTH = 16

# CORS: the frontend is served by this same origin, so cross-origin access is
# not required in normal operation. These entries only support optional dev
# setups such as a separate static server on port 8080.
ALLOWED_ORIGINS = [
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://127.0.0.1:8080",
    "http://localhost:8080",
]
