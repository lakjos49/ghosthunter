-- GhostHunter local SQLite schema.
-- File contents are never stored here, only metadata, hashes, and
-- computed findings.

CREATE TABLE IF NOT EXISTS scans (
    scan_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    path            TEXT NOT NULL,
    started_at      TEXT NOT NULL,
    completed_at    TEXT,
    duration_seconds REAL,
    files_scanned   INTEGER DEFAULT 0,
    files_skipped   INTEGER DEFAULT 0,
    executables     INTEGER DEFAULT 0,
    scripts         INTEGER DEFAULT 0,
    archives        INTEGER DEFAULT 0,
    hidden_files    INTEGER DEFAULT 0,
    low_risk        INTEGER DEFAULT 0,
    medium_risk     INTEGER DEFAULT 0,
    high_risk       INTEGER DEFAULT 0,
    critical_risk   INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS files (
    file_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         INTEGER NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    path            TEXT NOT NULL,
    filename        TEXT NOT NULL,
    extension       TEXT,
    size_bytes      INTEGER,
    created_ts      TEXT,
    modified_ts     TEXT,
    accessed_ts     TEXT,
    is_hidden       INTEGER DEFAULT 0,
    is_system       INTEGER DEFAULT 0,
    is_readonly     INTEGER DEFAULT 0,
    sha256          TEXT,
    md5             TEXT,
    mime_type       TEXT,
    detected_type   TEXT,
    extension_mismatch INTEGER DEFAULT 0,
    double_extension   INTEGER DEFAULT 0,
    entropy         REAL,
    risk_score      INTEGER DEFAULT 0,
    risk_level      TEXT DEFAULT 'LOW'
);
CREATE INDEX IF NOT EXISTS idx_files_scan_id ON files(scan_id);
CREATE INDEX IF NOT EXISTS idx_files_risk_level ON files(risk_level);
CREATE INDEX IF NOT EXISTS idx_files_sha256 ON files(sha256);

CREATE TABLE IF NOT EXISTS findings (
    finding_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id         INTEGER NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    label           TEXT NOT NULL,
    points           INTEGER NOT NULL,
    category        TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_file_id ON findings(file_id);

CREATE TABLE IF NOT EXISTS pe_analysis (
    pe_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id         INTEGER NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    architecture    TEXT,
    entry_point     TEXT,
    image_base      TEXT,
    num_sections    INTEGER,
    imported_dlls   TEXT,     -- JSON array
    compile_timestamp TEXT,
    company_name    TEXT,
    product_name    TEXT,
    original_filename TEXT,
    has_version_info INTEGER DEFAULT 0,
    max_section_entropy REAL,
    unusual_section_names INTEGER DEFAULT 0,
    error           TEXT
);

CREATE TABLE IF NOT EXISTS archive_analysis (
    archive_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id         INTEGER NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    file_count      INTEGER,
    total_uncompressed_size INTEGER,
    compression_ratio REAL,
    extensions_inside TEXT,   -- JSON array
    nested_archives TEXT,     -- JSON array
    executables_inside TEXT,  -- JSON array
    scripts_inside  TEXT,     -- JSON array
    suspicious_names TEXT,    -- JSON array
    error           TEXT
);

CREATE TABLE IF NOT EXISTS script_analysis (
    script_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id         INTEGER NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    indicators      TEXT,     -- JSON array
    line_count      INTEGER,
    error           TEXT
);
