from ipaddress import ip_address
import csv
from io import StringIO
import os
import re
import sqlite3

from flask import Flask, Response, flash, redirect, render_template, request, url_for

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-key")

DATABASE = "database.db"
SEVERITIES = ("High", "Medium", "Low")
STATUSES = ("Active", "Monitoring", "Resolved")
SOURCES = ("Manual", "VirusTotal", "AbuseIPDB", "OSINT", "Internal")
PER_PAGE = 10
THREAT_TYPE_PATTERN = re.compile(r"^[A-Za-z0-9 ._/-]{2,60}$")
SOURCE_PATTERN = re.compile(r"^[A-Za-z0-9 ._/-]{2,60}$")


# Database Connection
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    ensure_schema(conn)
    return conn


def ensure_schema(conn):
    conn.execute(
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

    columns = {row["name"] for row in conn.execute("PRAGMA table_info(threats)").fetchall()}
    migrations = {
        "source": "ALTER TABLE threats ADD COLUMN source TEXT NOT NULL DEFAULT 'Manual'",
        "status": "ALTER TABLE threats ADD COLUMN status TEXT NOT NULL DEFAULT 'Active'",
        "notes": "ALTER TABLE threats ADD COLUMN notes TEXT NOT NULL DEFAULT ''",
        "created_at": "ALTER TABLE threats ADD COLUMN created_at TEXT NOT NULL DEFAULT ''",
        "updated_at": "ALTER TABLE threats ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''",
    }

    for column, statement in migrations.items():
        if column not in columns:
            conn.execute(statement)

    conn.execute("CREATE INDEX IF NOT EXISTS idx_threats_severity ON threats(severity)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_threats_status ON threats(status)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_threats_created_at ON threats(created_at)")
    conn.execute("UPDATE threats SET created_at=CURRENT_TIMESTAMP WHERE created_at=''")
    conn.execute("UPDATE threats SET updated_at=created_at WHERE updated_at=''")
    conn.commit()


def validate_threat_form(form):
    ip = form.get("ip", "").strip()
    threat_type = form.get("threat_type", "").strip()
    severity = form.get("severity", "").strip()
    source = form.get("source", "Manual").strip() or "Manual"
    status = form.get("status", "Active").strip()
    notes = form.get("notes", "").strip()
    errors = []

    try:
        ip_address(ip)
    except ValueError:
        errors.append("Enter a valid IPv4 or IPv6 address.")

    if not THREAT_TYPE_PATTERN.fullmatch(threat_type):
        errors.append("Threat type must be 2-60 characters and use letters, numbers, spaces, dots, dashes, slashes, or underscores.")

    if severity not in SEVERITIES:
        errors.append("Choose a valid severity.")

    if status not in STATUSES:
        errors.append("Choose a valid status.")

    if not SOURCE_PATTERN.fullmatch(source):
        errors.append("Source must be 2-60 characters and use letters, numbers, spaces, dots, dashes, slashes, or underscores.")

    if len(notes) > 500:
        errors.append("Notes must stay under 500 characters.")

    return {
        "ip": ip,
        "threat_type": threat_type,
        "severity": severity,
        "source": source,
        "status": status,
        "notes": notes,
    }, errors


def build_filter_sql(filters):
    clauses = []
    params = []

    if filters["keyword"]:
        clauses.append("(ip LIKE ? OR threat_type LIKE ? OR severity LIKE ? OR source LIKE ? OR status LIKE ? OR notes LIKE ?)")
        keyword = f"%{filters['keyword']}%"
        params.extend([keyword, keyword, keyword, keyword, keyword, keyword])

    if filters["severity"]:
        clauses.append("severity = ?")
        params.append(filters["severity"])

    if filters["status"]:
        clauses.append("status = ?")
        params.append(filters["status"])

    if filters["source"]:
        clauses.append("source LIKE ?")
        params.append(f"%{filters['source']}%")

    return f"WHERE {' AND '.join(clauses)}" if clauses else "", params


def build_threat_query(filters, limit=None, offset=None):
    where_sql, params = build_filter_sql(filters)
    query = f"""
        SELECT *
        FROM threats
        {where_sql}
        ORDER BY
            CASE severity
                WHEN 'High' THEN 1
                WHEN 'Medium' THEN 2
                ELSE 3
            END,
            created_at DESC,
            id DESC
    """
    if limit is not None:
        query += " LIMIT ?"
        params.append(limit)

    if offset is not None:
        query += " OFFSET ?"
        params.append(offset)

    return query, params


def build_count_query(filters):
    where_sql, params = build_filter_sql(filters)
    return f"SELECT COUNT(*) FROM threats {where_sql}", params


def get_filters():
    severity = request.args.get("severity", "").strip()
    status = request.args.get("status", "").strip()

    return {
        "keyword": request.args.get("keyword", "").strip(),
        "severity": severity if severity in SEVERITIES else "",
        "status": status if status in STATUSES else "",
        "source": request.args.get("source", "").strip(),
    }


# Dashboard
@app.route("/")
def index():
    filters = get_filters()
    page = max(request.args.get("page", 1, type=int), 1)
    conn = get_db()
    count_query, count_params = build_count_query(filters)
    filtered_total = conn.execute(count_query, count_params).fetchone()[0]
    total_pages = max((filtered_total + PER_PAGE - 1) // PER_PAGE, 1)

    if page > total_pages:
        page = total_pages

    query, params = build_threat_query(filters, PER_PAGE, (page - 1) * PER_PAGE)
    threats = conn.execute(query, params).fetchall()

    counts = conn.execute(
        """
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN severity='High' THEN 1 ELSE 0 END) AS high,
            SUM(CASE WHEN severity='Medium' THEN 1 ELSE 0 END) AS medium,
            SUM(CASE WHEN severity='Low' THEN 1 ELSE 0 END) AS low,
            SUM(CASE WHEN status='Active' THEN 1 ELSE 0 END) AS active
        FROM threats
        """
    ).fetchone()

    severity_breakdown = conn.execute(
        """
        SELECT severity AS label, COUNT(*) AS count
        FROM threats
        GROUP BY severity
        ORDER BY
            CASE severity
                WHEN 'High' THEN 1
                WHEN 'Medium' THEN 2
                ELSE 3
            END
        """
    ).fetchall()

    status_breakdown = conn.execute(
        """
        SELECT status AS label, COUNT(*) AS count
        FROM threats
        GROUP BY status
        ORDER BY
            CASE status
                WHEN 'Active' THEN 1
                WHEN 'Monitoring' THEN 2
                ELSE 3
            END
        """
    ).fetchall()

    source_breakdown = conn.execute(
        """
        SELECT source AS label, COUNT(*) AS count
        FROM threats
        GROUP BY source
        ORDER BY count DESC, source
        LIMIT 5
        """
    ).fetchall()
    chart_counts = [
        row["count"]
        for group in (severity_breakdown, status_breakdown, source_breakdown)
        for row in group
    ]

    conn.close()

    return render_template(
        "index.html",
        threats=threats,
        total=counts["total"] or 0,
        high=counts["high"] or 0,
        medium=counts["medium"] or 0,
        low=counts["low"] or 0,
        active=counts["active"] or 0,
        filters=filters,
        severities=SEVERITIES,
        statuses=STATUSES,
        severity_breakdown=severity_breakdown,
        status_breakdown=status_breakdown,
        source_breakdown=source_breakdown,
        chart_max=max(chart_counts) if chart_counts else 1,
        pagination={
            "page": page,
            "total_pages": total_pages,
            "filtered_total": filtered_total,
            "has_prev": page > 1,
            "has_next": page < total_pages,
            "prev_page": page - 1,
            "next_page": page + 1,
        }
    )


# Add Threat
@app.route("/add", methods=["GET", "POST"])
def add():
    if request.method == "POST":
        threat, errors = validate_threat_form(request.form)

        if errors:
            for error in errors:
                flash(error, "danger")
            return render_template(
                "add.html",
                threat=threat,
                severities=SEVERITIES,
                statuses=STATUSES,
                sources=SOURCES
            ), 400

        conn = get_db()

        conn.execute(
            """
            INSERT INTO threats(ip, threat_type, severity, source, status, notes)
            VALUES(?,?,?,?,?,?)
            """,
            (
                threat["ip"],
                threat["threat_type"],
                threat["severity"],
                threat["source"],
                threat["status"],
                threat["notes"],
            )
        )

        conn.commit()
        conn.close()

        flash("Threat added successfully.", "success")
        return redirect(url_for("index"))

    return render_template(
        "add.html",
        threat=None,
        severities=SEVERITIES,
        statuses=STATUSES,
        sources=SOURCES
    )


# Delete Threat
@app.post("/delete/<int:id>")
def delete(id):
    conn = get_db()
    result = conn.execute("DELETE FROM threats WHERE id=?", (id,))

    conn.commit()
    conn.close()

    if result.rowcount:
        flash("Threat deleted.", "success")
    else:
        flash("Threat not found.", "warning")

    return redirect(url_for("index"))


@app.post("/status/<int:id>")
def update_status(id):
    status = request.form.get("status", "").strip()

    if status not in STATUSES:
        flash("Choose a valid status.", "danger")
        return redirect(request.referrer or url_for("index"))

    conn = get_db()
    result = conn.execute(
        """
        UPDATE threats
        SET status=?,
            updated_at=CURRENT_TIMESTAMP
        WHERE id=?
        """,
        (status, id)
    )
    conn.commit()
    conn.close()

    if result.rowcount:
        flash("Status updated.", "success")
    else:
        flash("Threat not found.", "warning")

    return redirect(request.referrer or url_for("index"))


# Edit Threat
@app.route("/edit/<int:id>", methods=["GET", "POST"])
def edit(id):
    conn = get_db()
    threat = conn.execute("SELECT * FROM threats WHERE id=?", (id,)).fetchone()

    if threat is None:
        conn.close()
        flash("Threat not found.", "warning")
        return redirect(url_for("index"))

    if request.method == "POST":
        updated_threat, errors = validate_threat_form(request.form)

        if errors:
            conn.close()
            for error in errors:
                flash(error, "danger")
            return render_template(
                "edit.html",
                threat={**dict(threat), **updated_threat},
                severities=SEVERITIES,
                statuses=STATUSES,
                sources=SOURCES
            ), 400

        conn.execute(
            """
            UPDATE threats
            SET ip=?,
                threat_type=?,
                severity=?,
                source=?,
                status=?,
                notes=?,
                updated_at=CURRENT_TIMESTAMP
            WHERE id=?
            """,
            (
                updated_threat["ip"],
                updated_threat["threat_type"],
                updated_threat["severity"],
                updated_threat["source"],
                updated_threat["status"],
                updated_threat["notes"],
                id,
            )
        )

        conn.commit()
        conn.close()

        flash("Threat updated successfully.", "success")
        return redirect(url_for("index"))

    conn.close()

    return render_template(
        "edit.html",
        threat=threat,
        severities=SEVERITIES,
        statuses=STATUSES,
        sources=SOURCES
    )


@app.route("/threat/<int:id>")
def detail(id):
    conn = get_db()
    threat = conn.execute("SELECT * FROM threats WHERE id=?", (id,)).fetchone()
    conn.close()

    if threat is None:
        flash("Threat not found.", "warning")
        return redirect(url_for("index"))

    return render_template("detail.html", threat=threat, statuses=STATUSES)


# Search
@app.route("/search")
def search():
    filters = get_filters()
    threats = []
    searched = any(filters.values())

    if searched:
        query, params = build_threat_query(filters)
        conn = get_db()
        threats = conn.execute(query, params).fetchall()
        conn.close()

    return render_template(
        "search.html",
        filters=filters,
        threats=threats,
        searched=searched,
        severities=SEVERITIES,
        statuses=STATUSES
    )


@app.route("/export")
def export_csv():
    filters = get_filters()
    query, params = build_threat_query(filters)
    conn = get_db()
    threats = conn.execute(query, params).fetchall()
    conn.close()

    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "IP Address", "Threat Type", "Severity", "Source", "Status", "Notes", "Created At", "Updated At"])

    for threat in threats:
        writer.writerow([
            threat["id"],
            threat["ip"],
            threat["threat_type"],
            threat["severity"],
            threat["source"],
            threat["status"],
            threat["notes"],
            threat["created_at"],
            threat["updated_at"],
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=threat-intelligence-export.csv"}
    )


if __name__ == "__main__":
    app.run(debug=True)
