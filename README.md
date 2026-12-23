# FamilyVault

A private, self-hosted, end-to-end encrypted (E2EE) digital family locker for storing, organizing, and securely sharing important family documents.

> **Current Status:** **Phase 10 — Optional AI Features** (Complete — All 10 Phases Implemented)

---

## Architecture Principles

1. **Zero-Knowledge Server Design (Cryptographic Layer in Phases 3–4):** Documents will be encrypted and decrypted locally in the user's browser so the backend never receives plaintext documents or document decryption keys.
2. **Modular Monolith:** Clean separation inside `backend/app/modules/` across API routers, business services, database repositories, ORM models, and Pydantic schemas.
3. **Strict Access Isolation:** Family administrators manage membership and roles only (`admin`, `member`, `viewer`). Membership is validated per family on every family-scoped endpoint, and administrators have no implicit access to other members' private documents.
4. **Secure Sessions & Passwords:** Passwords are hashed with **Argon2id** (`argon2-cffi`). Sessions and family invitations use cryptographically random 256-bit tokens stored strictly as SHA-256 hashes in PostgreSQL; browser sessions are delivered via `HttpOnly`, `SameSite=Lax` cookies.

---

## Project Structure

```text
FamilyVault/
├── .github/workflows/ci.yml   # GitHub Actions CI (backend lint/test/alembic + frontend lint/test/build)
├── .env.example               # Development environment template
├── .env.production.example    # Hardened home-server environment template
├── .gitignore                 # Ignores secrets, virtualenvs, node_modules, local DB/storage/backups
├── docker-compose.yml         # Local development stack (postgres, backend, frontend)
├── docker-compose.prod.yml    # Hardened home-server production stack (+ Caddy HTTPS, worker, backup)
├── infra/
│   ├── caddy/Caddyfile        # HTTPS reverse proxy (internal CA over WireGuard or ACME)
│   ├── wireguard/             # Split-tunnel WireGuard wg0 server/peer template
│   ├── linux/                 # Ubuntu/Debian server hardening & UFW firewall scripts
│   ├── monitoring/            # Prometheus scrape template for /health/metrics
│   └── scripts/               # Secret generator, healthcheck monitor, backup & restore drills
├── backend/
│   ├── alembic/               # Alembic migrations (0001: users, user_sessions, families, memberships, invitations)
│   ├── app/
│   │   ├── api/v1/health.py   # /health, /health/ready, /api/v1/info
│   │   ├── core/              # Settings, Argon2id/token security helpers, JSON logging, error handlers
│   │   ├── db/                # SQLAlchemy 2.0 Base, engine, session, model registry
│   │   ├── modules/
│   │   │   ├── audit/         # Immutable security audit trail (never logs secrets/plaintext)
│   │   │   ├── auth/          # Registration, TOTP MFA, CSRF, sessions, revocation
│   │   │   ├── devices/       # Trusted device registration and revocation
│   │   │   ├── documents/     # Encrypted document metadata, categories, tags, quotas, trash/restore
│   │   │   ├── families/      # Family workspaces, invitations, roles, membership validation
│   │   │   ├── keys/          # Opaque client-encrypted key backups, rotation, family public keys
│   │   │   ├── notifications/ # Expiration reminders, notification dashboard, privacy-safe SMTP
│   │   │   ├── sharing/       # E2EE recipient shares, family-wide sharing, expiration, revocation
│   │   │   ├── storage/       # Self-hosted encrypted binary blob storage with SHA-256 verification
│   │   │   └── users/         # Individual user accounts & profile updates
│   │   └── main.py            # FastAPI app factory, CORS, request ID & security headers
│   ├── tests/                 # Pytest unit, integration, and multi-account isolation tests
│   └── pyproject.toml
├── frontend/
│   ├── src/
│   │   ├── components/        # Layout shell and shadcn/ui-style primitives
│   │   ├── lib/
│   │   │   ├── ai/            # Opt-in client-only OCR, classification, HMAC duplicate check, NL search & summary
│   │   │   ├── crypto/        # Client Argon2id, AES-256-GCM envelopes, ECDH P-256 wrapping, test vectors
│   │   │   ├── api.ts         # Typed Zod API client
│   │   │   └── auth.tsx       # AuthProvider, in-memory key store & route guards
│   │   ├── pages/             # Login, Register/Invite, Dashboard, Family, Vault Keys, Security, Status
│   │   └── App.tsx            # Router + TanStack Query + AuthProvider
│   └── package.json
├── BACKUP_AND_RECOVERY.md     # 3-2-1 backups, GFS retention, storage healing & ransomware recovery
├── DEPLOYMENT.md              # Home-server hardware specs, VPN/TLS setup, monitoring & recovery
├── ENCRYPTION_DESIGN.md       # E2EE key hierarchy, envelope spec, and recovery limitations
├── SECURITY.md                # Security controls and vulnerability check commands
├── THREAT_MODEL.md            # STRIDE threat analysis and pen-test preparation
├── CHANGELOG.md
└── DEVELOPMENT_PROGRESS.md
```

---

## Getting Started

### 1. Configure Environment Variables

```bash
cp .env.example .env
# Edit .env and set a strong POSTGRES_PASSWORD
```

### 2. Option A — Run Full Stack with Docker Compose

```bash
docker compose up --build
```

- Frontend UI: `http://localhost:3000`
- Backend API: `http://localhost:8000`
- API Liveness: `http://localhost:8000/health`
- Database Readiness: `http://localhost:8000/health/ready`

### 2. Option B — Run Locally for Development

#### Backend (FastAPI)

```bash
cd backend
uv venv --python 3.12
source .venv/bin/activate
uv pip install -e ".[dev]"

# Apply database migrations (defaults to sqlite:///./familyvault_dev.db if DATABASE_URL is unset)
alembic upgrade head

# Start API
uvicorn app.main:app --reload --port 8000
```

#### Frontend (React + Vite)

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. Vite automatically proxies `/api` and `/health` requests to `http://localhost:8000`.

---

## Running Tests & Linters

### Backend

```bash
cd backend
.venv/bin/ruff check .
.venv/bin/pytest
```

### Frontend

```bash
cd frontend
npm run lint
npm test
npm run build
```
