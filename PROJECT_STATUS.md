# NeuroNix Project Status

**Current Milestone:** Milestone 1 & 2 (In Progress — Backend & Frontend Foundation, Message & File Security)  
**Last Verified Tag:** None yet  

## Completed Features
- Repository initialization and root `.gitignore` secret/artifact protection.

## In Progress / Pending Features
- **Milestone 1 & 2 (Foundation + Message & File Security):**
  - Backend foundation (`GET /health`, SQLite persistence, CORS, rate limiting, security guards)
  - Message scam & impersonation analysis (`POST /api/analyze/message`)
  - File threat inspection (`POST /api/analyze/file/hash-check`, `POST /api/analyze/file`) for PDF, APK, ZIP, DOC/DOCX, XLS/XLSX, and images
  - History API (`GET/DELETE /api/history`)
  - Flutter Web & Android foundation shell (minimalist white Material 3 theme)
  - Message Protection, File Scanner, and Security History UI screens
- **Milestone 3 (Call Recording Analysis & Privacy Settings):**
  - Audio call analysis (`POST /api/analyze/call`) and Call Protection UI
  - Privacy & retention settings (`GET/PUT /api/settings`) and Privacy Settings UI
- **Milestone 4 (Android Native Integrations):**
  - Android `ACTION_VIEW` / `ACTION_SEND` file interception and safe chooser handoff
  - SAF call recording directory monitoring (`WorkManager`)
  - Android message share integration
- **Milestone 5 (Threat Intelligence, Security Training & Polish):**
  - Cross-incident indicator correlation (`POST /api/threat-intelligence/correlate`)
  - Interactive security training (`GET /api/training/scenarios`, `POST /api/training/submit`)
  - Local notifications and final cross-platform verification

## Known Limitations
- Web builds cannot perform Android-only native file interception, background SAF directory monitoring, or system-level share-target background monitoring.
- External threat intelligence and AI interpretation fall back to deterministic local inspection / simulated mode when external API credentials are absent or unreachable.
- Zero external detections do not guarantee a file, message, or call is safe; results distinguish confirmed findings from heuristic/AI interpretations.

## Current Bugs
- None recorded yet.

## Exact Run Commands
- **Backend tests:** `cd backend; C:\Users\SHUBH\.local\bin\uv.exe run pytest` (once `backend/` is initialized)
- **Backend server:** `cd backend; C:\Users\SHUBH\.local\bin\uv.exe run uvicorn app.main:app --host 127.0.0.1 --port 8000`
- **Frontend analyze & test:** `cd frontend; D:\Flutter\flutter\bin\flutter.bat analyze; D:\Flutter\flutter\bin\flutter.bat test`
- **Frontend Web:** `cd frontend; D:\Flutter\flutter\bin\flutter.bat run -d chrome`
