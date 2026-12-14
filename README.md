# NMAP ANALYZER

An authorized network assessment dashboard built with React/Vite, FastAPI, MongoDB, and Nmap. It accepts Nmap XML reports and allowlisted private IP scans, stores results per account, produces deterministic exposure observations, optionally retrieves NVD CVE candidates and AI explanations, and exports PDF reports.

## Run locally

1. Configure `backend/.env` using the variables below. Use a long random `JWT_SECRET_KEY`; never commit this file.
2. Install backend packages and start the API:

   ```powershell
   cd backend
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   uvicorn app.main:app --reload
   ```

3. In another terminal, start the frontend:

   ```powershell
   cd frontend
   npm install
   npm run dev
   ```

Open the Vite URL, register an account, then upload an Nmap XML report or scan an authorized IP. New accounts have isolated scan history.

## Container deployment

Copy `backend/.env.example` to `backend/.env`, set the real MongoDB URI and a securely generated JWT secret, and configure the authorized target allowlist. Then run `docker compose up --build -d` and open `http://localhost:8080` (or the port set with `WEB_PORT`). Put a TLS reverse proxy and managed secrets in front of this stack before exposing it publicly. The live scan endpoint is synchronous, so allow up to the configured scan timeout at any upstream proxy.

## Backend environment

```dotenv
MONGODB_URI=mongodb+srv://...
JWT_SECRET_KEY=replace-with-at-least-32-random-characters
NMAP_ALLOWED_TARGETS=127.0.0.1,192.168.1.10
# Optional. Enables richer NVD request limits.
NVD_API_KEY=
# Optional. AI explanations remain disabled without this key.
OPENAI_API_KEY=
OPENAI_MODEL=gpt-4o-mini
# Optional when Nmap is not on PATH
NMAP_PATH=C:\\Program Files (x86)\\Nmap\\nmap.exe
FRONTEND_ORIGINS=http://localhost:5173,http://127.0.0.1:5173
```

Use the exact private IPs that you are authorized to assess in `NMAP_ALLOWED_TARGETS`. The scanner independently requires a private or loopback IP and uses fixed Nmap arguments, no shell, and a timeout. Uploaded report provenance cannot be independently established; upload only reports you are authorized to analyze.

DNS lookup accepts any valid hostname and returns addresses using the backend system resolver; it does not scan the host. Passive subdomain discovery requires `NMAP_ALLOWED_DOMAINS` to contain comma-separated domain roots that you own or have permission to assess. Restart the backend after changing `.env`. Subdomain discovery searches public Certificate Transparency records through crt.sh; those historical records are neither exhaustive nor guaranteed to resolve, and the app does not scan discovered names automatically. Live scanning still requires an exact private or local IP in `NMAP_ALLOWED_TARGETS`; adding a public IP there does not make it scannable.

## Features

- Account registration/login with PBKDF2 password hashing, signed short-lived bearer tokens, and per-account scan ownership.
- Bounded UTF-8 Nmap XML upload parsed with `defusedxml`; fixed-profile authorized live scans.
- Saved scan history, search, severity totals, host and port detail.
- Evidence-linked security observations. Exposed services and version strings are not treated as confirmed vulnerabilities.
- Optional NVD keyword candidates; each is explicitly marked as an unverified possible match. NVD product CPE and affected version ranges require manual verification.
- Optional AI explanations constrained to the supplied observations. The AI integration is disabled when `OPENAI_API_KEY` is absent.
- AI explanations send the relevant scan observations to the configured OpenAI API only after the user requests an explanation.
- Scan comparison by host, protocol, port, and service; PDF assessment report download.

## API overview

- `POST /api/auth/register`, `POST /api/auth/login`
- `POST /api/scans/upload`, `POST /api/scans/live`
- `GET /api/scans/`, `GET /api/scans/{scan_id}`
- `POST /api/scans/{scan_id}/analyze`, `POST /api/scans/{scan_id}/explain`
- `POST /api/scans/{scan_id}/ask`
- `GET /api/scans/{scan_id}/report.pdf`
- `GET /api/scans/compare/{first_id}/{second_id}`
- `POST /api/recon/resolve`, `POST /api/recon/subdomains`

All scan endpoints require `Authorization: Bearer <access_token>`. Production launch still requires deployment-specific TLS, secret management, monitoring, and a distributed rate limiter; the local development configuration is not a production hosting setup.
