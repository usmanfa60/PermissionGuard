# Architecture

## Components

The PySide6 interface calls service methods. The scan worker validates and scans a sequential batch off the UI thread; each APK manifest is parsed in a child Python process with a timeout and cooperative cancellation. SQLAlchemy persists results to SQLite in the per-user data directory. Permission knowledge, security rules, and tracker signatures are local JSON resources. Report exporters write PDF, CSV, and JSON files locally.

```mermaid
flowchart LR
  U[Analyst] --> UI[PySide6 UI]
  UI --> W[Batch scan worker]
  W --> V[ZIP validator]
  V --> P[Androguard child process]
  P --> A[Deterministic rules and scoring]
  A --> S[Scan service]
  S --> DB[(SQLite via SQLAlchemy)]
  UI --> R[Report service]
  R --> DB
  R --> F[PDF / CSV / JSON]
```

## Trust boundaries

APK bytes are untrusted. Validation rejects unsafe archive paths and excessive archive characteristics before Androguard sees the file. The parser child is terminated after the configured timeout or on cancellation. The child is not constrained by an operating-system memory quota, and ZIP validation can consume CPU on large-but-within-limit archives. No archive member is extracted to disk and no APK code is run.

Database calls use SQLAlchemy parameter binding and SQLite foreign keys. Passwords use Argon2id; recovery codes are random, one-time, and stored as salted scrypt hashes. Administrator checks are service-side for account operations and database backup/restore. The application is local-only and contains no telemetry or network client.

## Data flow

```mermaid
sequenceDiagram
  participant User
  participant UI
  participant Worker
  participant Parser
  participant Rules
  participant DB
  User->>UI: Select or drop APK batch
  UI->>Worker: Start sequential scan
  Worker->>Worker: Validate archive and stream hashes
  Worker->>Parser: Parse in child process
  Parser-->>Worker: Metadata JSON or failure
  Worker->>Rules: Analyze evidence and score
  Worker->>DB: Persist application, scan, permissions, certificates, findings
  DB-->>UI: Saved scan IDs and batch outcomes
```

## Runtime requirements

Python 3.11-3.13, PySide6, Androguard, SQLAlchemy, Argon2, Pydantic, Platformdirs, Cryptography, and ReportLab. See `pyproject.toml` for compatible dependency ranges.