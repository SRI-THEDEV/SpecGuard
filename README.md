# SpecGuard

**SpecGuard** is a lightweight, privacy-first **Automated API Security and Authorization Testing Engine** featuring differential authorization scanning (`User A` vs. `User B` vs. `Unauthenticated`) and a **local AI remediation engine powered by Ollama (`qwen3.5:4b`)**.

Zero local Docker containers are required. Cloud Supabase PostgreSQL is supported out of the box with automatic fallback to local SQLite (`specguard_local.db`).

---

## Workspace Layout

```text
SpecGuard/
├── vulnerable-target-api/           # Deliberately flawed FastAPI expense-tracker test target
│   ├── main.py                      # 5 endpoints (2 control routes + 3 intentional flaws)
│   ├── seed_tokens.py               # Prints HS256 JWTs for user_a / user_b & sample IDs
│   └── requirements.txt
└── specguard-engine/
    ├── backend/                     # FastAPI scanner backend, AI explainer, CLI & tests
    │   ├── app/
    │   │   ├── parser.py            # OpenAPI 3.0 & 3.1 parser (nullable + anyOf null)
    │   │   ├── fuzzer.py            # Async httpx 3-context differential fuzzer
    │   │   ├── comparator.py        # BOLA/IDOR, MISSING_AUTH, PASS classifier
    │   │   ├── db.py                # Supabase REST or automatic SQLite fallback
    │   │   ├── ai_explainer.py      # 3-tier fallback: Ollama -> Gemini -> Template
    │   │   └── main.py              # REST API routes with CORS enabled
    │   ├── cli.py                   # CI/CD CLI (exits 1 on CRITICAL/HIGH findings)
    │   ├── tests/test_scanner.py    # pytest unit & end-to-end suite
    │   ├── .env.example
    │   └── requirements.txt
    ├── frontend/                    # React (Vite) + Tailwind CSS dashboard
    ├── .github/workflows/
    │   └── specguard.yml            # Example PR check workflow
    └── supabase_schema.sql          # Supabase PostgreSQL DDL for scans/endpoints/findings
```

---

## Quick Start

### 1. Start Local AI Remediation Engine (Ollama)
Install [Ollama](https://ollama.com) and pull/run the default lightweight model:
```bash
ollama run qwen3.5:4b
```
SpecGuard calls `http://localhost:11434/api/chat` with `"think": false` and `"options": {"num_ctx": 4096}` so responses stay fast on CPU-only laptops. Only structural metadata (`vuln_type`, method, path, HTTP statuses, and leaked JSON **key names**) is sent—never JWT tokens or raw payload values.

If Ollama is unavailable, SpecGuard falls back automatically to:
1. **Gemini API** (if `GEMINI_API_KEY` is set in `.env`)
2. **Built-in FastAPI/Express fix template** (always available offline)

---

### 2. Set Up & Run `vulnerable-target-api` (Terminal 1)
```bash
cd vulnerable-target-api
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS/Linux:
# source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --port 8001 --reload
```

Print valid test tokens and sample `user_a` expense IDs:
```bash
python seed_tokens.py
```

---

### 3. Set Up & Run `specguard-engine/backend` (Terminal 2)
```bash
cd specguard-engine/backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env   # optional; runs with SQLite + local Ollama defaults
uvicorn app.main:app --port 8000 --reload
```

Run the `pytest` suite (verifies OpenAPI 3.0/3.1 parsing, 3-tier AI fallback, and all 5 target endpoints):
```bash
pytest -v
```

---

### 4. Run the CLI Against the Live Target
```bash
cd specguard-engine/backend
python cli.py scan \
  --spec http://127.0.0.1:8001/openapi.json \
  --url http://127.0.0.1:8001 \
  --token-a "<TOKEN_A>" \
  --token-b "<TOKEN_B>" \
  --sample-id exp-101 \
  --explain
```
- Add `--read-only` to run `GET` endpoints only and skip destructive routes (`DELETE`).
- Add `--save-db` to persist CLI scan results into Supabase or `specguard_local.db`.
- Exit code is `1` if any `CRITICAL` or `HIGH` finding is detected, `0` otherwise.

---

### 5. Set Up & Run the React Dashboard (Terminal 3)
```bash
cd specguard-engine/frontend
npm install
npm run dev
```
Open `http://localhost:5173`.
- Check the top-right status pill: green **Local AI Ready (Ollama: qwen3.5:4b)** or amber **Local AI Offline (Fallback Mode)**.
- Click **New Scan**, enter `http://127.0.0.1:8001`, paste `TOKEN_A`, `TOKEN_B`, and sample IDs (`exp-101, exp-102`).
- Click any finding row to open the **Side-by-Side Diff Viewer** and click **Generate Local AI Fix**.

---

### 6. Optional: Enable Cloud Supabase Storage
1. Create a project in [Supabase](https://supabase.com) and run `specguard-engine/supabase_schema.sql` in the SQL Editor.
2. Set `SUPABASE_URL` and `SUPABASE_KEY` in `specguard-engine/backend/.env`.
3. Restart the backend — the dashboard pill automatically switches from **SQLite Local** to **Supabase**.
