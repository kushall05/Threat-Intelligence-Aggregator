import sqlite3

conn = sqlite3.connect("database.db")
conn.row_factory = sqlite3.Row

cursor = conn.cursor()

cursor.execute(
    """
    CREATE TABLE IF NOT EXISTS threats(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL,
        threat_type TEXT NOT NULL,
        severity TEXT NOT NULL,
        source TEXT NOT NULL DEFAULT 'Manual',
        status TEXT NOT NULL DEFAULT 'Active',
        notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """
)

columns = {row["name"] for row in cursor.execute("PRAGMA table_info(threats)").fetchall()}
migrations = {
    "source": "ALTER TABLE threats ADD COLUMN source TEXT NOT NULL DEFAULT 'Manual'",
    "status": "ALTER TABLE threats ADD COLUMN status TEXT NOT NULL DEFAULT 'Active'",
    "notes": "ALTER TABLE threats ADD COLUMN notes TEXT NOT NULL DEFAULT ''",
    "created_at": "ALTER TABLE threats ADD COLUMN created_at TEXT NOT NULL DEFAULT ''",
    "updated_at": "ALTER TABLE threats ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''",
}

for column, statement in migrations.items():
    if column not in columns:
        cursor.execute(statement)

cursor.execute("CREATE INDEX IF NOT EXISTS idx_threats_severity ON threats(severity)")
cursor.execute("CREATE INDEX IF NOT EXISTS idx_threats_status ON threats(status)")
cursor.execute("CREATE INDEX IF NOT EXISTS idx_threats_created_at ON threats(created_at)")
cursor.execute("UPDATE threats SET created_at=CURRENT_TIMESTAMP WHERE created_at=''")
cursor.execute("UPDATE threats SET updated_at=created_at WHERE updated_at=''")

sample_data = [
    ("192.168.1.10", "Malware", "High", "Internal", "Active", "Suspicious internal host beaconing to unknown endpoints."),
    ("8.8.8.8", "Phishing", "Medium", "OSINT", "Monitoring", "Reported in a phishing infrastructure watchlist."),
    ("10.0.0.5", "Ransomware", "High", "Manual", "Active", "Endpoint showed ransomware-like file activity."),
    ("1.1.1.1", "Botnet", "Low", "OSINT", "Monitoring", "Seen in older botnet enrichment data."),
    ("172.16.5.4", "Trojan", "Medium", "Internal", "Active", "Flagged by endpoint telemetry."),
    ("192.168.15.22", "Spyware", "High", "Manual", "Active", "Credential access behavior requires review."),
    ("203.0.113.1", "DDoS", "High", "AbuseIPDB", "Monitoring", "High-volume traffic source reported externally."),
    ("198.51.100.8", "Rootkit", "Medium", "VirusTotal", "Monitoring", "Multiple detections from reputation source."),
    ("45.33.32.1", "Keylogger", "Low", "OSINT", "Low-confidence indicator from open source feed."),
    ("192.0.2.15", "Adware", "Low", "Manual", "Resolved", "Cleaned and kept for historical reporting."),
]

existing_count = cursor.execute("SELECT COUNT(*) FROM threats").fetchone()[0]

if existing_count == 0:
    cursor.executemany(
        """
        INSERT INTO threats(ip, threat_type, severity, source, status, notes)
        VALUES(?,?,?,?,?,?)
        """,
        sample_data
    )

conn.commit()

conn.close()

print("Database Ready!")
