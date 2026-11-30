# Database design

SQLite is created under the current user's application-data directory. SQLAlchemy declarative models define users, one-time recovery-code hashes, applications, scans, scan permissions, security findings, components, extracted certificates, audit logs, and per-user settings. Foreign keys and cascading deletes keep scan children consistent. SHA-256 is unique per application record; rescanning the same bytes creates another scan record associated with the existing application.

```mermaid
erDiagram
  USERS ||--o{ SCANS : starts
  APPLICATIONS ||--o{ SCANS : has
  SCANS ||--o{ SCAN_PERMISSIONS : declares
  SCANS ||--o{ SECURITY_FINDINGS : produces
  SCANS ||--o{ COMPONENTS : contains
  SCANS ||--o{ CERTIFICATES : presents
  USERS ||--o{ RECOVERY_CODES : owns
  USERS ||--o{ AUDIT_LOGS : generates
  USERS ||--o{ SETTINGS : owns
```

The current models are initialized with SQLAlchemy `create_all`; a migration framework and versioned migrations are not implemented. `database/setup_database.py` creates an empty schema for demonstrations. Authentication values are hashed, but the database file itself is not encrypted.