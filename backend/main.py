"""Password Security Analyzer - FastAPI application.

Runs fully locally. Passwords arrive via POST bodies, are analysed in
memory, and are never written to logs, files or storage of any kind.
"""

from __future__ import annotations

import logging
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from .analyzer import analyse
from .config import ALLOWED_ORIGINS
from .generator import GenerationError, generate_password
from .logging_utils import configure_logging
from .models import (
    AnalysisResponse,
    AnalyzeRequest,
    GenerateRequest,
    GenerateResponse,
)

configure_logging()
logger = logging.getLogger("backend")

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

app = FastAPI(
    title="Password Security Analyzer",
    version="1.0.0",
    description="Local-only password strength analysis and secure generation.",
    docs_url="/api/docs",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    # FastAPI's default handler echoes submitted values back inside 422
    # responses, which would leak passwords. Return field locations and
    # messages only.
    safe_errors = [
        {"loc": error.get("loc"), "msg": error.get("msg"), "type": error.get("type")}
        for error in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": safe_errors})


@app.exception_handler(Exception)
async def unhandled_exception_handler(
    request: Request, exc: Exception
) -> JSONResponse:
    # Log the failure without any request payload details.
    logger.error(
        "Unhandled error while processing %s %s",
        request.method,
        request.url.path,
    )
    return JSONResponse(
        status_code=500, content={"detail": "Internal server error."}
    )


@app.post("/api/analyze", response_model=AnalysisResponse)
def analyze_password(payload: AnalyzeRequest) -> AnalysisResponse:
    return AnalysisResponse.from_result(analyse(payload.password))


@app.post("/api/generate", response_model=GenerateResponse)
def generate_password_endpoint(payload: GenerateRequest) -> GenerateResponse:
    try:
        password = generate_password(
            length=payload.length,
            use_lowercase=payload.use_lowercase,
            use_uppercase=payload.use_uppercase,
            use_numbers=payload.use_numbers,
            use_specials=payload.use_specials,
        )
    except GenerationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return GenerateResponse(password=password)


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok"}


if not FRONTEND_DIR.is_dir():  # pragma: no cover - misconfiguration guard
    raise RuntimeError(f"Frontend directory not found: {FRONTEND_DIR}")

# Mounted last so /api/* routes always take precedence.
app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    from .config import HOST, PORT

    uvicorn.run("backend.main:app", host=HOST, port=PORT)
