import sqlite3
from werkzeug.security import generate_password_hash

conn = sqlite3.connect("database.db")
conn.row_factory = sqlite3.Row

cursor = conn.cursor()

# 1. Threats Table
cursor.execute(
    """
    CREATE TABLE IF NOT EXISTS threats(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT NOT NULL,
        threat_type TEXT NOT NULL,
        severity TEXT NOT NULL,
        source TEXT NOT NULL DEFAULT 'Manual',
        status TEXT NOT NULL DEFAULT 'Active',
        country TEXT NOT NULL DEFAULT 'Unknown',
        country_code TEXT NOT NULL DEFAULT 'XX',
        isp TEXT NOT NULL DEFAULT 'Unknown ISP',
        notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """
)

# 2. Users Table
cursor.execute(
    """
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'Analyst',
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """
)

columns = {row["name"] for row in cursor.execute("PRAGMA table_info(threats)").fetchall()}
migrations = {
    "source": "ALTER TABLE threats ADD COLUMN source TEXT NOT NULL DEFAULT 'Manual'",
    "status": "ALTER TABLE threats ADD COLUMN status TEXT NOT NULL DEFAULT 'Active'",
    "country": "ALTER TABLE threats ADD COLUMN country TEXT NOT NULL DEFAULT 'Unknown'",
    "country_code": "ALTER TABLE threats ADD COLUMN country_code TEXT NOT NULL DEFAULT 'XX'",
    "isp": "ALTER TABLE threats ADD COLUMN isp TEXT NOT NULL DEFAULT 'Unknown ISP'",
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

# Default Admin User Seeding
user_count = cursor.execute("SELECT COUNT(*) FROM users").fetchone()[0]
if user_count == 0:
    cursor.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
        ("admin", generate_password_hash("admin123"), "Admin")
    )
    cursor.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
        ("analyst", generate_password_hash("analyst123"), "Analyst")
    )

# Sample Threats Seeding
sample_data = [
    ("185.220.101.5", "Ransomware C2", "High", "AbuseIPDB", "Active", "Germany", "DE", "Host Europe GmbH", "Associated with LockBit 3.0 command and control infrastructure. Outbound beaconing detected."),
    ("193.56.29.18", "APT Exfiltration", "High", "VirusTotal", "Active", "Russia", "RU", "Chang Way Technologies", "Exfiltrating encrypted archives from internal host 10.0.0.45. Flagged by EDR rules."),
    ("103.251.167.20", "Phishing Portal", "Medium", "OSINT", "Active", "India", "IN", "Bhasha Telecom Services", "Hosting fake Microsoft 365 login portal targeting corporate employees."),
    ("177.12.89.41", "Banking Botnet", "High", "Internal", "Active", "Brazil", "BR", "Claro Brasil", "Injecting malicious web forms into online banking web sessions."),
    ("45.142.214.99", "DDoS Vector", "Medium", "AbuseIPDB", "Monitoring", "Netherlands", "NL", "IP Volume Inc", "NTP amplification vector targeting perimeter firewalls. Traffic spiked to 45 Gbps."),
    ("114.119.130.88", "Web Shell Drop", "High", "Manual", "Active", "Singapore", "SG", "Huawei Cloud Service", "Attempted unauthorized POST requests to /upload.php trying to drop a PHP web shell."),
    ("192.168.1.10", "Malware", "High", "Internal", "Active", "Internal Network", "IN", "Private Subnet", "Suspicious internal host beaconing to unknown endpoints."),
    ("8.8.8.8", "Phishing", "Medium", "OSINT", "Monitoring", "United States", "US", "Google LLC", "Reported in a phishing infrastructure watchlist."),
    ("10.0.0.5", "Ransomware", "High", "Manual", "Active", "Internal Network", "IN", "Private Subnet", "Endpoint showed ransomware-like file activity."),
    ("1.1.1.1", "Botnet", "Low", "OSINT", "Monitoring", "Australia", "AU", "Cloudflare, Inc.", "Seen in older botnet enrichment data."),
    ("172.16.5.4", "Trojan", "Medium", "Internal", "Active", "Internal Network", "IN", "Private Subnet", "Flagged by endpoint telemetry."),
    ("192.168.15.22", "Spyware", "High", "Manual", "Active", "Internal Network", "IN", "Private Subnet", "Credential access behavior requires review."),
    ("203.0.113.1", "DDoS", "High", "AbuseIPDB", "Monitoring", "Germany", "DE", "Example Telecom", "High-volume traffic source reported externally."),
    ("198.51.100.8", "Rootkit", "Medium", "VirusTotal", "Monitoring", "Netherlands", "NL", "Host Provider BV", "Multiple detections from reputation source."),
    ("45.33.32.1", "Keylogger", "Low", "OSINT", "Active", "United States", "US", "Linode LLC", "Low-confidence indicator from open source feed."),
    ("192.0.2.15", "Adware", "Low", "Manual", "Resolved", "United States", "US", "TEST-NET-1", "Cleaned and kept for historical reporting."),
]

# Insert missing samples if they don't exist yet
for item in sample_data:
    exists = cursor.execute("SELECT id FROM threats WHERE ip=?", (item[0],)).fetchone()
    if not exists:
        cursor.execute(
            """
            INSERT INTO threats(ip, threat_type, severity, source, status, country, country_code, isp, notes)
            VALUES(?,?,?,?,?,?,?,?,?)
            """,
            item
        )

# Update default values for pre-existing records if XX
cursor.execute("UPDATE threats SET country='United States', country_code='US', isp='Google LLC' WHERE ip='8.8.8.8' AND country_code='XX'")
cursor.execute("UPDATE threats SET country='Australia', country_code='AU', isp='Cloudflare, Inc.' WHERE ip='1.1.1.1' AND country_code='XX'")
cursor.execute("UPDATE threats SET country='United States', country_code='US', isp='Linode LLC' WHERE ip='45.33.32.1' AND country_code='XX'")


conn.commit()
conn.close()

print("Database Ready with Users & GeoIP Schema!")

