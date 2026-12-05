# NeuroNix

NeuroNix is a cross-platform digital security and scam-prevention assistant for **Android** and **Web**, powered by a Python FastAPI security analysis backend and a minimalist Material 3 Flutter client.

## Architecture

- `backend/` — FastAPI REST API, SQLAlchemy/SQLite persistence (`backend/neuronix.db` local default), deterministic & external threat intelligence integrations, safe non-executing file/archive/APK/document inspection, call recording analysis, threat indicator correlation, and interactive security training.
- `frontend/` — Flutter (Android & Web) minimalist white Material 3 client with 8 sections: Home Dashboard, Message Protection, File Scanner, Call Protection, Threat Intelligence, Security History (local-first + optional sync), Security Training, and Privacy Settings, plus Android native file-opening and SAF folder monitoring integrations.

## Security & Privacy Principles

- **Local-First & Consent-Driven:** Security history is stored locally first with configurable retention and backend sync; external file or audio uploads require explicit user consent (files check SHA-256 hashes first).
- **Honest Risk Classification:** Uses five exact risk categories (`Low Risk`, `Suspicious`, `High Risk`, `Critical Risk`, `Inconclusive`). Confirmed scanner/static findings are strictly separated from AI/heuristic interpretations, and zero detections never claim an item is safe.
- **Safe File & Archive Handling:** Uploaded files are never executed and are guarded by size limits, MIME/magic-byte checks, path traversal and symlink rejection, and ZIP expansion ratio/uncompressed size caps.
- **No Credential Exposure:** Secrets stay strictly in local `.env` (git-ignored) and are never exposed in client code, logs, or version control.

## Running Locally

### Backend
```powershell
cd backend
Copy-Item .env.example .env
# Edit .env with optional external threat intelligence / AI keys (runs in local/simulated mode if omitted)
C:\Users\SHUBH\.local\bin\uv.exe sync
C:\Users\SHUBH\.local\bin\uv.exe run uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

If Windows Store `python.exe` blocks `.venv\Scripts\python.exe`, run with uv's standalone CPython interpreter:
```powershell
cd backend
$env:PYTHONPATH="$PWD;$PWD\.venv\Lib\site-packages"
C:\Users\SHUBH\AppData\Roaming\uv\python\cpython-3.12-windows-x86_64-none\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Run backend tests:
```powershell
cd backend
$env:PYTHONPATH="$PWD;$PWD\.venv\Lib\site-packages"
C:\Users\SHUBH\AppData\Roaming\uv\python\cpython-3.12-windows-x86_64-none\python.exe -m pytest -v
```

### Frontend (Flutter Web & Android)
```powershell
cd frontend
D:\Flutter\flutter\bin\flutter.bat pub get
D:\Flutter\flutter\bin\flutter.bat analyze
D:\Flutter\flutter\bin\flutter.bat test
D:\Flutter\flutter\bin\flutter.bat run -d chrome
```

By default, Flutter Web (local dev) and Android point to the deployed Cloud Run API (`https://neuronix-869078600313.asia-south1.run.app`), while hosted Web deployments automatically use same-origin (`Uri.base.origin`). To point the frontend at a local backend instead:
```powershell
D:\Flutter\flutter\bin\flutter.bat run -d chrome --dart-define=API_BASE_URL=http://127.0.0.1:8000
```

See [PROJECT_STATUS.md](./PROJECT_STATUS.md) for verified milestone status, run commands, and platform limitations.
