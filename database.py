import sqlite3

conn = sqlite3.connect("database.db")

cursor = conn.cursor()

cursor.execute("""

CREATE TABLE IF NOT EXISTS threats(

id INTEGER PRIMARY KEY AUTOINCREMENT,

ip TEXT,

threat_type TEXT,

severity TEXT

)

""")

sample_data=[

("192.168.1.10","Malware","High"),

("8.8.8.8","Phishing","Medium"),

("10.0.0.5","Ransomware","High"),

("1.1.1.1","Botnet","Low"),

("172.16.5.4","Trojan","Medium"),

("192.168.15.22","Spyware","High"),

("203.0.113.1","DDoS","High"),

("198.51.100.8","Rootkit","Medium"),

("45.33.32.1","Keylogger","Low"),

("192.0.2.15","Adware","Low")

]

existing_count = cursor.execute("SELECT COUNT(*) FROM threats").fetchone()[0]

if existing_count == 0:
    cursor.executemany(

    "INSERT INTO threats(ip,threat_type,severity) VALUES(?,?,?)",

    sample_data

    )

conn.commit()

conn.close()

print("Database Ready!")
