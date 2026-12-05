# NeuroNix Backend

Defensive security analysis API built with FastAPI, SQLAlchemy, and SQLite.

## Capabilities

- **Health & Capabilities**: `GET /health`
- **Message Fraud & Phishing Analysis**: `POST /api/analyze/message`
  - Detects OTP/credential theft, fake KYC/account suspension, digital arrest & authority impersonation, remote-access support scams, payment manipulation, fake job/task scams, investment fraud, and urgency/secrecy tactics.
  - Extracts phone numbers, URLs, domains, emails, UPI/payment IDs, hashes, and impersonated organizations.
- **Privacy-First File Security**:
  - `POST /api/analyze/file/hash-check` checks SHA-256 against external threat intelligence without uploading file bytes.
  - `POST /api/analyze/file` performs safe local static inspection (never executing uploaded files) for `PDF`, `APK`, `ZIP`, `DOC/DOCX`, `XLS/XLSX`, and images (`PNG/JPG/JPEG/WEBP/GIF/BMP`), with zip-bomb and path-traversal guards.
  - External file uploads require explicit `external_upload_consent=true` when the hash is unknown.
- **Call Recording Analysis**: `POST /api/analyze/call`
  - Validates `MP3`, `WAV`, `M4A`, and `AAC` audio headers and extracts duration/metadata safely.
  - Requires `external_consent=true` for external speech transcription and never fabricates transcripts when unavailable; explicitly notes that voice never proves caller identity.
- **Incident History**: `GET /api/history`, `GET /api/history/{id}`, `DELETE /api/history/{id}`, `DELETE /api/history`
- **Privacy & Retention Settings**: `GET /api/settings`, `PUT /api/settings`
- **Threat Intelligence Correlation**: `POST /api/threat-intelligence/correlate`
  - Correlates phones, URLs, domains, hashes, emails, payment IDs, and impersonated organizations across stored incidents with evidence and timeline, without claiming actor attribution from text similarity alone.
- **Interactive Security Training**: `GET /api/training/scenarios`, `POST /api/training/submit`
  - Interactive scam awareness scenarios across 7 fraud categories.

## Local Setup & Run

```powershell
cd backend
cp .env.example .env
uv venv .venv --python 3.12
uv pip install --python .venv/Scripts/python.exe -r requirements.txt
.venv/Scripts/python.exe -m uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

## Running Tests

```powershell
cd backend
.venv/Scripts/python.exe -m pytest -v
```
