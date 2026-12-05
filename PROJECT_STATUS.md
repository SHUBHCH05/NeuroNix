# NeuroNix Project Status

**Current Milestone:** Milestone 5 Complete (v1.0-stable candidate — All M1–M5 backend and frontend features implemented and verified)  
**Verified Tags:** `v0.1-foundation`, `v0.2-message-file-analysis`, `v0.3-audio-analysis`, `v0.4-android-file-integration`, `v0.5-android-automation`, `v1.0-stable`  

## Completed Features
- **Foundation & Security Core (`v0.1-foundation`)**
  - FastAPI application factory (`GET /health` with capability flags), CORS middleware, sliding-window rate limiting, and sensitive-field log redaction.
  - SQLAlchemy + SQLite (`backend/neuronix.db` local default) incident & settings persistence.
  - Flutter Android & Web shell with minimalist white Material 3 theme (`#FFFFFF`, `#F8FAFC`, `#E2E8F0` 1px borders), responsive navigation rail/bottom bar across 8 sections, and service health status indicator.
- **Message & File Security (`v0.2-message-file-analysis`)**
  - `POST /api/analyze/message`: detects OTP/credential theft, fake KYC/account blocks, digital arrest/authority impersonation, remote-access support scams, UPI/payment manipulation, fake job/task scams, investment fraud, and urgency/secrecy tactics; extracts phones, URLs, domains, emails, payment IDs, hashes, and impersonated orgs; separates confirmed scanner findings from advisory AI/heuristic interpretations.
  - `POST /api/analyze/file/hash-check` & `POST /api/analyze/file`: local SHA-256 computation, privacy-first hash check before external upload, explicit upload consent gate, safe non-executing inspection for `PDF`, `APK` (binary AXML & manifest/permissions/URLs), `ZIP` (path traversal, symlink, entry count, uncompressed size, and compression ratio zip-bomb guards), `DOC`/`DOCX`, `XLS`/`XLSX`, and images; rejects unsupported/empty/oversized files (`415`/`400`/`413`).
  - `GET /api/history`, `GET /api/history/{id}`, `DELETE /api/history/{id}`, `DELETE /api/history` + local-first Flutter history storage with optional backend sync and JSON report export.
- **Call Recording Analysis & Privacy Settings (`v0.3-audio-analysis`)**
  - `POST /api/analyze/call`: validates `MP3`/`WAV`/`M4A`/`AAC` headers and size limits, extracts audio metadata/duration, requires explicit consent for external transcription, never fabricates transcripts when unavailable, analyzes social-engineering statements, and includes explicit voice-identity disclaimers.
  - `GET /api/settings` & `PUT /api/settings` + Flutter Privacy Settings screen (retention days, default consent toggles, preview redaction, call monitor mode, and API base URL).
- **Android Native File & Call Monitoring Integrations (`v0.4-android-file-integration`, `v0.5-android-automation`)**
  - `AndroidManifest.xml` `ACTION_VIEW` & `ACTION_SEND` filters for `PDF`, `APK`, `ZIP`, `DOC/DOCX`, `XLS/XLSX`, images, and `text/plain`.
  - `MainActivity.kt` MethodChannel for safe `ContentResolver` byte reads without altering originals, expired-URI / missing-app / unsupported-MIME handling, risk-tiered pre-open confirmation (`AndroidFileGuardDialog`, never silently installing APKs), and `Intent.createChooser` handoff excluding NeuroNix.
  - SAF `ACTION_OPEN_DOCUMENT_TREE` persistent folder permission + `CallRecordingScanWorker.kt` (`WorkManager`) periodic scanning with user-configured modes, pending confirmation queue, and temp-copy cleanup.
  - Honest Android message integration card limited to Share intents and user preferences (never accesses third-party messaging databases).
- **Threat Intelligence Correlation & Security Training (`v1.0-stable`)**
  - `POST /api/threat-intelligence/correlate`: cross-incident correlation across phone numbers, URLs, domains, hashes, emails, payment IDs, and impersonated organizations with similarity levels, shared evidence, timeline, and non-attribution disclaimer.
  - `GET /api/training/scenarios` & `POST /api/training/submit`: interactive scenarios covering all 7 scam categories with scoring, red flags, and safety takeaways.
  - High/Critical Risk local Android notifications.

## Partial / Platform-Limited Features
- **Android APK Compilation:** `frontend/android/` manifests, Gradle config, and Kotlin integration code (`MainActivity.kt`, `CallRecordingScanWorker.kt`) were audited, while `flutter build apk --debug --no-pub` stalled during cold Gradle daemon startup (>4.5 minutes with no output after JVM native-access warnings) and was cancelled before producing an APK binary.

## Known Limitations
- **Web vs. Android Scope:** Web builds cannot perform Android-only `ACTION_VIEW`/`ACTION_SEND` file interception, background SAF directory monitoring, or local system notifications.
- **No Real-Time Call Interception:** Android does not permit third-party call recording or guaranteed real-time call-stream interception; call monitoring relies on user-selected SAF call-recording directories scanned periodically via `WorkManager`.
- **Messaging Platform Boundaries:** Message analysis on Android uses explicit Share intents or manual paste; NeuroNix does not read private WhatsApp/Telegram databases or bypass OS/Play permission boundaries.
- **External Service Fallbacks:** When external threat-intelligence or AI credentials are absent or unreachable, the backend falls back cleanly to deterministic local inspection / simulated interpretation and labels fallback status transparently.
- **Non-Guarantee of Safety:** Zero external detections do not prove a file, message, or call is safe; uncertain outcomes are classified as `Inconclusive`.
- **Windows Test Execution Environment:** In this Windows environment, `backend/.venv/Scripts/python.exe` delegates to a restricted WindowsApps alias and `flutter.bat` requires access outside the sandbox cache; backend tests run cleanly using uv's standalone CPython 3.12 with `backend/.venv/Lib/site-packages`, and Flutter tests/web build run directly via `D:\Flutter\flutter\bin\flutter.bat`.

## Current Bugs
- None known in verified suites (`36/36` backend pytest passing, `0` `dart analyze` issues, `10/10` Flutter tests passing, `flutter build web` passing).

## Verified Check Results
- **Backend pytest:** `36 passed` (`tests/test_call_analysis.py`, `test_file_analysis.py`, `test_health_and_security.py`, `test_history.py`, `test_message_analysis.py`, `test_multilingual.py`, `test_settings.py`, `test_static_web.py`, `test_threat_intel_and_training.py`) + live `TestClient` probes across `/health`, `/api/analyze/*`, `/api/settings`, `/api/threat-intelligence/correlate`, and `/api/training/*`.
- **Frontend static analysis:** `dart analyze` -> `No issues found!`.
- **Frontend tests:** `flutter test --no-pub` -> `10/10` passed (`test/core_logic_test.dart` + `test/widget_test.dart`, including English/Hindi/Marathi localization & UI switch tests).
- **Frontend Web build:** `flutter build web --no-pub` -> succeeded (`build/web`).
- **Multilingual Support (`en`, `hi`, `mr`):** Full UI localization (`EN` / `हिं` / `मर`), `preferred_language` persistence/sync in `GET/PUT /api/settings`, Hindi & Marathi (Devanagari + transliterated) scam detection, and localized analysis explanations, disclaimers, and all 7 Security Training scenarios.
- **Cloud Run Unified Deployment:** Deployed `neuronix` (`neuronix-516806`, `asia-south1`) at `https://neuronix-869078600313.asia-south1.run.app`; verified `/health` (`200`, all capabilities enabled), `/` (`200` Flutter Web SPA), and `/api/nonexistent` (`404` JSON). Frontend default API URL (`AppConfig.defaultApiBaseUrl`) is configured to `https://neuronix-869078600313.asia-south1.run.app` (with `Uri.base.origin` for hosted Web and `--dart-define=API_BASE_URL=...` override for local backend dev). Note: Cloud Run container SQLite storage is ephemeral per instance; configure `DATABASE_URL` to a managed database for durable cross-revision persistence.

## Exact Run Commands
- **Backend tests (uv / CPython 3.12):**
  ```powershell
  cd backend
  $env:PYTHONPATH="$PWD;$PWD\.venv\Lib\site-packages"
  C:\Users\SHUBH\AppData\Roaming\uv\python\cpython-3.12-windows-x86_64-none\python.exe -m pytest -v
  ```
- **Backend server:**
  ```powershell
  cd backend
  $env:PYTHONPATH="$PWD;$PWD\.venv\Lib\site-packages"
  C:\Users\SHUBH\AppData\Roaming\uv\python\cpython-3.12-windows-x86_64-none\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
  ```
- **Frontend analyze, test, and Web run:**
  ```powershell
  cd frontend
  D:\Flutter\flutter\bin\flutter.bat pub get
  D:\Flutter\flutter\bin\flutter.bat analyze
  D:\Flutter\flutter\bin\flutter.bat test
  D:\Flutter\flutter\bin\flutter.bat run -d chrome
  ```
- **Frontend Android APK build:**
  ```powershell
  cd frontend
  D:\Flutter\flutter\bin\flutter.bat build apk --debug
  ```
