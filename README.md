# NeuroNix

NeuroNix is a cross-platform digital security and scam-prevention assistant for **Android** and **Web**, backed by a Python FastAPI security analysis service.

## Architecture

- `backend/` — FastAPI REST API, SQLAlchemy/SQLite persistence, deterministic & external threat intelligence integrations, safe file/archive/APK/document inspection, call recording analysis, and threat correlation.
- `frontend/` — Flutter (Android & Web) minimalist Material 3 client with local-first security history, message/file/call analysis workflows, threat intelligence correlation, security training, and Android native file/directory integrations.

## Security & Privacy Principles

- Local-first history storage with configurable backend synchronization and retention preferences.
- Explicit user consent before uploading files or audio externally; SHA-256 hash checks run before external file uploads.
- Zero external detections do not guarantee safety; confirmed static/scanner findings are strictly separated from AI/heuristic interpretations, and uncertain cases are marked `Inconclusive`.
- Uploaded files are never executed and are protected by size limits, MIME/magic-byte validation, path traversal checks, and archive expansion guards.

## Running Locally

### Backend
```powershell
cd backend
# Copy backend/.env.example to backend/.env and configure credentials if available
C:\Users\SHUBH\.local\bin\uv.exe sync
C:\Users\SHUBH\.local\bin\uv.exe run uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Run backend tests:
```powershell
cd backend
C:\Users\SHUBH\.local\bin\uv.exe run pytest
```

### Frontend (Flutter Web & Android)
```powershell
cd frontend
D:\Flutter\flutter\bin\flutter.bat pub get
D:\Flutter\flutter\bin\flutter.bat analyze
D:\Flutter\flutter\bin\flutter.bat test
D:\Flutter\flutter\bin\flutter.bat run -d chrome
```

See [PROJECT_STATUS.md](./PROJECT_STATUS.md) for current milestone progress, implemented capabilities, and platform limitations.
