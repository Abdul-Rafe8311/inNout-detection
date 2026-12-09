# InNout

[![CI](https://github.com/Abdul-Rafe8311/inNout-detection/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Abdul-Rafe8311/inNout-detection/actions/workflows/ci.yml)

**Plug in a drive. See the verdict (hashed, scored, checked against live threat intel, and
cryptographically signed) before anyone opens a file.**

A real-time USB malware screening, threat-intelligence and forensic-integrity system, built as
the IS-353 Information Security course project (NUST SEECS). Every major feature maps to a
lecture week; see the **About** tab in the app or [`docs/COURSE_MAPPING.md`](docs/COURSE_MAPPING.md).

![InNout dashboard after clicking Simulate USB: 5 files scanned, 1 safe, 0 suspicious, 4 critical, with the entropy chart, risk matrix and scan queue](docs/images/dashboard.jpg)

*The Live tab after **Simulate USB**: 5 inert test files scanned into 1 safe / 0 suspicious /
4 critical (one file raised from suspicious by threat intel), entropy per file, the likelihood × impact risk matrix, and the live scan queue.*

## What it does

- **Detects** a drive within a second and scans it safely (never executes anything): SHA-256,
  entropy, magic bytes, double extensions and right-to-left tricks, hidden single-byte-XOR
  executables, YARA rules, Authenticode presence.
- **Checks threat intel by hash only**: local IOC list, CIRCL (known-good), MalwareBazaar and
  VirusTotal. File contents never leave the machine; an offline mode is built in.
- **Scores risk** as likelihood × impact on a 5×5 matrix, with plain-English reasons and MITRE
  ATT&CK IDs for every verdict.
- **Protects the evidence:** an AES-256-GCM quarantine vault, a hash-chained tamper-evident
  audit log, and scan reports signed with RSA-PSS / Ed25519 / DSA that anyone can verify offline.

## Quickstart

Needs Python **3.11–3.13** (not 3.14 yet), Node.js 20+ and Git. Full steps, the `.env` settings
and troubleshooting are in the [runbook](qa_demo/README.md).

```bash
git clone https://github.com/Abdul-Rafe8311/inNout-detection.git && cd inNout-detection

python3.12 -m venv backend/.venv
backend/.venv/bin/pip install -r backend/requirements.txt
cp backend/.env.example backend/.env                 # then set AEGIS_VAULT_PASSPHRASE
backend/.venv/bin/python qa_demo/generate_payloads.py   # 12 inert demo files
(cd frontend && npm install)

# terminal 1: API on 127.0.0.1:8000 (set AEGIS_PORT / VITE_BACKEND_PORT if 8000 is busy)
cd backend && .venv/bin/python -m app
# terminal 2: dashboard at http://localhost:5173
cd frontend && npm run dev
```

**Windows (Command Prompt or PowerShell).** Use the official `py` launcher, not whatever
`python` is first on your `PATH` (see the MSYS2 note below):

```bat
git clone https://github.com/Abdul-Rafe8311/inNout-detection.git
cd inNout-detection

py -3.12 -m venv backend\.venv
backend\.venv\Scripts\python -m pip install -r backend\requirements.txt
copy backend\.env.example backend\.env
rem now edit backend\.env: set AEGIS_VAULT_PASSPHRASE
backend\.venv\Scripts\python qa_demo\generate_payloads.py
cd frontend && npm install && cd ..

rem terminal 1: API
cd backend && .venv\Scripts\python -m app
rem terminal 2: dashboard
cd frontend && npm run dev
```

> **MSYS2 / Git-Bash users:** if `python --version` resolves to `C:\msys64\mingw64\bin\python.exe`,
> `pip` fails with `externally-managed-environment` or is broken. That interpreter cannot build
> this project's environment. Always create the venv with `py -3.12 -m venv backend\.venv`;
> `python -m app` also prints a warning if it is started under MSYS2 Python.
>
> **API keys:** paste each key on one line in `backend\.env`, with no quotes or hyphens from a
> wrapped paste. A key in the wrong format is ignored (that provider stays off) and a warning
> naming the variable is logged. Keys belong only in `backend\.env`, never in `.env.example`.

Open the dashboard and click **Simulate USB**. Run `python -m app warm_cache` (from `backend/`)
shortly before a live demo to pre-fill the threat-intel cache. More Windows detail is in the
runbook.

```bash
backend/.venv/bin/python -m pytest      # 157 tests (intel is mocked: no real services or keys)
(cd backend && .venv/bin/ruff check .)  # lint
(cd frontend && npm run build)          # strict TypeScript build
```

Windows Command Prompt equivalents:

```bat
backend\.venv\Scripts\python -m pytest
cd backend && .venv\Scripts\ruff check . && cd ..
cd frontend && npm run build && cd ..
```

Two tests are known to fail on some Windows machines for environment reasons (a `yara` rule
compile error in `test_rtlo_exe_is_critical`, and `test_key_sizes_certificates_and_persistence`);
they fail identically on a clean checkout. Everything else passes.

### Good to know
- **Live tab:** shows the current scan only. Tick *Include earlier scans* for the all-time view.
- **Tamper demo (Integrity tab):** *tamper* is one-way (a second click returns 409) and *undo* is
  the only way back. The original record is kept in the database, so undo still works after a
  restart. Both need `AEGIS_DEMO_MODE=true` (403 otherwise).
- **Vault:** quarantine copies, never moves. *Export copy & verify* writes `*.quarantined` to
  `backend/data/restored/` (never overwriting an earlier export) and keeps the vault entry.
  Quarantine, export and delete-original are each chained into the audit log. The Integrity
  tab lists exported copies per item (with a *Copy path* button) and has a read-only, filterable
  "Audit trail records" viewer.

## Documentation

| Doc | What it covers |
|---|---|
| [`qa_demo/README.md`](qa_demo/README.md) | Setup, "10 minutes before class" runbook, 5-minute demo script, troubleshooting |
| [`docs/COURSE_MAPPING.md`](docs/COURSE_MAPPING.md) | Lecture week → feature → files, with C/I/A tags and honest gaps |
| [`docs/RESEARCH.md`](docs/RESEARCH.md) | USB threat landscape, case studies, commercial kiosks, what we do differently |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | USB attack surface, trust boundaries, STRIDE for InNout itself |
| [`docs/CRYPTO_DESIGN.md`](docs/CRYPTO_DESIGN.md) | Why each algorithm, measured AES-vs-3DES and signature benchmarks, what a CA adds |
| [`docs/RISK_REGISTER.md`](docs/RISK_REGISTER.md) | 14 scored risks with treatments, NIST CSF 2.0 and ISO 27001 mapping |
| [`docs/PRIVACY.md`](docs/PRIVACY.md) | GDPR principles applied, redaction, retention, third-party transfers |
| [`docs/VIVA_QA.md`](docs/VIVA_QA.md) | 25 likely examiner questions with crisp answers |
| [`docs/MASTER_PROMPT.md`](docs/MASTER_PROMPT.md) | The original build specification |

## Team

Replace the placeholders with your names before submitting.

| Member | Name | Module they present | Where to look |
|---|---|---|---|
| **M1** | [Member 1 name] | Backend and OS: USB monitor, safe traversal, AES-256-GCM quarantine vault | `backend/app/core/` |
| **M2** | [Member 2 name] | Detection and threat intel: entropy, magic bytes, XOR, YARA, risk scoring, intel providers | `backend/app/engine/` |
| **M3** | [Member 3 name] | API, integrity and signatures: WebSocket hub, audit hash chain, keystore, signed reports | `backend/app/api/`, `backend/app/crypto/` |
| **M4** | [Member 4 name] | Frontend UI/UX: SOC dashboard, forensic drawer, risk matrix, integrity panels | `frontend/src/` |
| **M5** | [Member 5 name] | QA, payloads, docs and GRC: tests, demo files, risk register, privacy, viva Q&A | `qa_demo/`, `docs/` |

## Honest limits

Static analysis only (no sandbox), so a brand-new threat can pass. **BadUSB-style device attacks
are not detected.** InNout reports; it cannot stop the OS mounting a drive. The self-signed
certificates add no trust by themselves, and the local API has no login (it is bound to
localhost and checks request origins). Details: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
and [`docs/RISK_REGISTER.md`](docs/RISK_REGISTER.md).

## Safety rules

Scanned files are never executed or opened. Intel lookups are hash-only and never download
samples. Demo payloads are inert bytes (no real malware, no real EICAR file). Secrets live only
in the git-ignored `backend/.env`.
