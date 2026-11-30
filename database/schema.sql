PRAGMA foreign_keys=ON;

CREATE TABLE applications (
	id INTEGER NOT NULL,
	app_name VARCHAR(256) NOT NULL,
	package_name VARCHAR(512) NOT NULL,
	version_name VARCHAR(128) NOT NULL,
	version_code VARCHAR(64) NOT NULL,
	min_sdk VARCHAR(32) NOT NULL,
	target_sdk VARCHAR(32) NOT NULL,
	file_size INTEGER NOT NULL,
	sha256 VARCHAR(64) NOT NULL,
	sha512 VARCHAR(128) NOT NULL,
	created_at DATETIME NOT NULL,
	PRIMARY KEY (id),
	UNIQUE (sha256)
);

CREATE TABLE users (
	id INTEGER NOT NULL,
	username VARCHAR(64) NOT NULL,
	email VARCHAR(254) NOT NULL,
	password_hash VARCHAR(512) NOT NULL,
	role VARCHAR(16) NOT NULL,
	account_status VARCHAR(16) NOT NULL,
	failed_login_attempts INTEGER NOT NULL,
	locked_until DATETIME,
	created_at DATETIME NOT NULL,
	last_login DATETIME,
	PRIMARY KEY (id),
	UNIQUE (username)
);

CREATE TABLE audit_logs (
	id INTEGER NOT NULL,
	user_id INTEGER,
	action VARCHAR(128) NOT NULL,
	event_type VARCHAR(32) NOT NULL,
	details TEXT NOT NULL,
	timestamp DATETIME NOT NULL,
	PRIMARY KEY (id),
	FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE SET NULL
);

CREATE TABLE recovery_codes (
	id INTEGER NOT NULL,
	user_id INTEGER NOT NULL,
	salt BLOB NOT NULL,
	code_hash BLOB NOT NULL,
	created_at DATETIME NOT NULL,
	PRIMARY KEY (id),
	FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE scans (
	id INTEGER NOT NULL,
	application_id INTEGER NOT NULL,
	user_id INTEGER,
	risk_score INTEGER NOT NULL,
	risk_level VARCHAR(16) NOT NULL,
	confidence VARCHAR(24) NOT NULL,
	scan_status VARCHAR(24) NOT NULL,
	scoring_version VARCHAR(32) NOT NULL,
	started_at DATETIME NOT NULL,
	completed_at DATETIME,
	manifest_text TEXT NOT NULL,
	PRIMARY KEY (id),
	FOREIGN KEY(application_id) REFERENCES applications (id) ON DELETE CASCADE,
	FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE SET NULL
);

CREATE TABLE settings (
	id INTEGER NOT NULL,
	user_id INTEGER,
	setting_key VARCHAR(128) NOT NULL,
	setting_value TEXT NOT NULL,
	PRIMARY KEY (id),
	UNIQUE (user_id, setting_key),
	FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE certificates (
	id INTEGER NOT NULL,
	scan_id INTEGER NOT NULL,
	subject TEXT NOT NULL,
	issuer TEXT NOT NULL,
	serial_number VARCHAR(256) NOT NULL,
	fingerprint_sha256 VARCHAR(64) NOT NULL,
	valid_from VARCHAR(64) NOT NULL,
	valid_until VARCHAR(64) NOT NULL,
	signature_algorithm VARCHAR(128) NOT NULL,
	public_key_algorithm VARCHAR(64) NOT NULL,
	public_key_size INTEGER,
	schemes VARCHAR(64) NOT NULL,
	PRIMARY KEY (id),
	FOREIGN KEY(scan_id) REFERENCES scans (id) ON DELETE CASCADE
);

CREATE TABLE components (
	id INTEGER NOT NULL,
	scan_id INTEGER NOT NULL,
	component_name VARCHAR(512) NOT NULL,
	component_type VARCHAR(32) NOT NULL,
	exported BOOLEAN NOT NULL,
	required_permission VARCHAR(512) NOT NULL,
	PRIMARY KEY (id),
	FOREIGN KEY(scan_id) REFERENCES scans (id) ON DELETE CASCADE
);

CREATE TABLE scan_permissions (
	id INTEGER NOT NULL,
	scan_id INTEGER NOT NULL,
	observed_permission_name VARCHAR(512) NOT NULL,
	PRIMARY KEY (id),
	UNIQUE (scan_id, observed_permission_name),
	FOREIGN KEY(scan_id) REFERENCES scans (id) ON DELETE CASCADE
);

CREATE TABLE security_findings (
	id INTEGER NOT NULL,
	scan_id INTEGER NOT NULL,
	rule_id VARCHAR(64) NOT NULL,
	title VARCHAR(256) NOT NULL,
	severity VARCHAR(16) NOT NULL,
	category VARCHAR(64) NOT NULL,
	evidence TEXT NOT NULL,
	explanation TEXT NOT NULL,
	recommendation TEXT NOT NULL,
	confidence VARCHAR(16) NOT NULL,
	PRIMARY KEY (id),
	FOREIGN KEY(scan_id) REFERENCES scans (id) ON DELETE CASCADE
);
