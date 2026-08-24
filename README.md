# Password Security Analyzer

A fully local web application for analyzing password strength and generating
secure passwords. No external APIs, no API keys, no database, and no internet
connection required - everything runs on your machine.

## Project Overview

The application lets a user type a password into a browser dashboard and
instantly receive:

- Character statistics (length, uppercase, lowercase, digits, special chars)
- An estimated entropy value in bits
- An overall strength rating (Very Weak / Weak / Moderate / Strong / Very Strong)
- A list of detected problems (too short, only letters, common passwords,
  obvious sequences, repeated characters, etc.)

It also includes a cryptographically secure password generator and a session
history of non-sensitive analysis results.

**Passwords are never logged, never persisted, and never sent anywhere except
to the local backend process running on your own machine.**

## Architecture

```
backend/                  FastAPI application (Python)
  __init__.py
  main.py                 App wiring, endpoints, error handlers, static mount
  analyzer.py             Pure in-memory strength analysis (counts, entropy,
                          issue detection, strength grading)
  generator.py            Secure password generation using the `secrets` module
  models.py               Pydantic request/response models with validation
  config.py               Limits, host/port, CORS allow-list
  logging_utils.py        Logging setup + password-redaction filter

frontend/                 Static dashboard served by the same backend
  index.html              Markup (analyzer, generator, history panels)
  css/style.css           Responsive dark theme styling
  js/app.js               Fetch calls to the local API, rendering, history

tests/                    pytest suite (unit, API, security)
  test_analyzer.py        Analysis logic
  test_generator.py       Generator behavior + CSPRNG guarantees
  test_api.py             Endpoints, validation, docs, CORS, static serving
  test_security.py        No-logging, no-persistence, safe-error assertions

requirements.txt          Runtime + test dependencies
pytest.ini                pytest configuration
```

Request flow: the browser page (served at `/`) posts JSON to `/api/analyze`
or `/api/generate` on the same origin. The backend analyzes/generates in
memory and returns JSON. The frontend keeps a small in-memory list of
non-sensitive results for the current session.

## Installation

Requires Python 3.11+ (developed against 3.14).

```powershell
# from the project root
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt     # Windows
# source .venv/bin/activate && pip install -r requirements.txt   # macOS/Linux
```

## How to Run the Application

```powershell
.venv\Scripts\python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Then open <http://127.0.0.1:8000> in your browser.

Alternatively:

```powershell
.venv\Scripts\python -m backend.main
```

Interactive API documentation is available at `/api/docs` (OpenAPI schema at
`/openapi.json`). The frontend is served from the same origin, so no CORS
configuration is needed in normal use.

## API Endpoints

| Method | Path            | Purpose                          |
| ------ | --------------- | -------------------------------- |
| POST   | `/api/analyze`  | Analyze a password               |
| POST   | `/api/generate` | Generate a secure password       |
| GET    | `/api/health`   | Liveness check                   |
| GET    | `/api/docs`     | Swagger UI                       |
| GET    | `/`             | The dashboard                    |

### Example Requests

Analyze a password:

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/analyze `
  -Method Post -ContentType "application/json" `
  -Body '{"password":"Tr0ub4dor&3"}'
```

```bash
curl -X POST http://127.0.0.1:8000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"password":"Tr0ub4dor&3"}'
```

Response (200):

```json
{
  "length": 11,
  "uppercase_count": 1,
  "lowercase_count": 7,
  "digit_count": 1,
  "special_count": 2,
  "entropy_bits": 68.4,
  "strength": "strong",
  "issues": []
}
```

Generate a password:

```bash
curl -X POST http://127.0.0.1:8000/api/generate \
  -H "Content-Type: application/json" \
  -d '{"length":24,"use_lowercase":true,"use_uppercase":true,"use_numbers":true,"use_specials":false}'
```

Response (200):

```json
{ "password": "qYt3mZx8pLw2nRb5vKj7hDqf" }
```

Validation failures return `422` with field locations and messages only -
submitted values are never echoed back.

## Deploying to Vercel

The repository is configured for Vercel's native FastAPI support: the root
`main.py` re-exports the app (`backend.main:app`) at a filename Vercel
auto-detects. The `frontend/` static files are promoted to Vercel's CDN
automatically at build time via the `StaticFiles` mount, and only the API
runs as a serverless function.

**Option A - Git integration (recommended):**

1. Push this repository to GitHub (see below).
2. Go to <https://vercel.com/new> and import the repository.
3. Vercel auto-detects the FastAPI app - no build command or env vars needed.
4. Deploy.

**Option B - Vercel CLI (version 48.1.8 or newer):**

```powershell
npm install -g vercel
vercel login
vercel deploy --prod
```

Deployment notes:

- Serverless functions have cold starts (the first request may take a few
  seconds).
- **Security trade-off:** once deployed publicly, passwords travel over TLS
  to Vercel's infrastructure and anyone with the URL can use your instance.
  The application itself still never logs or persists anything, but for real
  password checking prefer running it locally (`localhost` traffic never
  leaves your machine).

## How to Run Tests

```powershell
.venv\Scripts\python -m pytest
```

The suite covers: very weak passwords, strong passwords, empty input, very
long input, repeated characters, sequential/keyboard patterns, common
passwords (including as substrings such as `Password123`), Unicode input,
password generation, generator length validation, generator character-set
options, API validation, CORS behavior, and security requirements (passwords
are never written to logs or echoed in error responses; the frontend never
touches localStorage/sessionStorage/cookies).

## Security Decisions

1. **No persistence anywhere.** Passwords exist in memory for the duration of
   a single request/function call. Nothing is written to files, logs, a
   database, localStorage, sessionStorage, cookies, or IndexedDB.
2. **Logging defense-in-depth.** No code path logs request bodies. As an
   extra guard, a `SensitiveDataFilter` is attached to the root and uvicorn
   loggers that redacts anything resembling `password=...` before emission.
3. **Safe validation errors.** FastAPI's default 422 handler echoes submitted
   values back (`"input": ...`). A custom handler strips those values so an
   oversized password can never leak through an error response.
4. **Generic 500 responses.** Unhandled exceptions return
   `{"detail": "Internal server error."}` without stack traces or payload
   details.
5. **Secure randomness.** The generator uses Python's `secrets` module
   exclusively (CSPRNG) with a `secrets`-driven Fisher-Yates shuffle. The
   `random` module is deliberately not imported, and tests fail if it is.
6. **Input validation.** Analysis input is capped at 1024 characters;
   generated length must be between 8 and 128; at least one character
   category must be enabled.
7. **Strict CORS.** Only localhost origins on the expected ports are allowed;
   credentials are not permitted. Same-origin serving means CORS is not
   needed in normal operation.
8. **No external requests.** The frontend loads no CDN fonts/scripts and only
   ever fetches same-origin relative URLs (`/api/...`).
9. **Minimal dependencies.** FastAPI, Uvicorn, pytest, and httpx (needed by
   FastAPI's TestClient). Nothing else.
10. **Non-sensitive history only.** Session history stores timestamp,
    strength label, length, and entropy - never any part of the password -
    and lives only in a JavaScript variable.

## Limitations

- **Entropy is an estimate.** It uses a fixed pool size per character class
  (`length x log2(pool)`). Real attacker behavior (dictionary attacks,
  cracking rigs) varies; treat the numbers as comparative, not absolute.
- **Common-password detection uses a small embedded list** (~50 entries) with
  substring matching. It catches classics like `Password123`, but it is not a
  replacement for a full breached-password corpus such as Have I Been Pwned's
  lists (which would require either a large local dataset or network access).
- **Unicode pooling is heuristic.** Non-ASCII characters get a conservative
  pool contribution since true Unicode entropy depends on what an attacker
  assumes.
- **Strength caps are heuristic.** Detected patterns cap the rating (e.g. a
  common-password match caps at Very Weak) rather than computing per-pattern
  crack times.
- **Clipboard use.** Copying a generated password places it on the system
  clipboard, which other local applications could read. Clear it if this
  matters to you.
- **Local HTTP, not HTTPS.** Traffic between the browser tab and the local
  process never leaves the machine, so TLS would add nothing here, but do not
  expose this server beyond localhost.
