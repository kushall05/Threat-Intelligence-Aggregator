from ipaddress import ip_address
import os
import re
import sqlite3

from flask import Flask, flash, redirect, render_template, request, url_for

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-key")

DATABASE = "database.db"
SEVERITIES = ("High", "Medium", "Low")
THREAT_TYPE_PATTERN = re.compile(r"^[A-Za-z0-9 ._/-]{2,60}$")


# Database Connection
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def validate_threat_form(form):
    ip = form.get("ip", "").strip()
    threat_type = form.get("threat_type", "").strip()
    severity = form.get("severity", "").strip()
    errors = []

    try:
        ip_address(ip)
    except ValueError:
        errors.append("Enter a valid IPv4 or IPv6 address.")

    if not THREAT_TYPE_PATTERN.fullmatch(threat_type):
        errors.append("Threat type must be 2-60 characters and use letters, numbers, spaces, dots, dashes, slashes, or underscores.")

    if severity not in SEVERITIES:
        errors.append("Choose a valid severity.")

    return {"ip": ip, "threat_type": threat_type, "severity": severity}, errors


# Dashboard
@app.route("/")
def index():
    conn = get_db()
    threats = conn.execute(
        """
        SELECT *
        FROM threats
        ORDER BY
            CASE severity
                WHEN 'High' THEN 1
                WHEN 'Medium' THEN 2
                ELSE 3
            END,
            id DESC
        """
    ).fetchall()

    counts = conn.execute(
        """
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN severity='High' THEN 1 ELSE 0 END) AS high,
            SUM(CASE WHEN severity='Medium' THEN 1 ELSE 0 END) AS medium,
            SUM(CASE WHEN severity='Low' THEN 1 ELSE 0 END) AS low
        FROM threats
        """
    ).fetchone()

    conn.close()

    return render_template(
        "index.html",
        threats=threats,
        total=counts["total"] or 0,
        high=counts["high"] or 0,
        medium=counts["medium"] or 0,
        low=counts["low"] or 0
    )


# Add Threat
@app.route("/add", methods=["GET", "POST"])
def add():
    if request.method == "POST":
        threat, errors = validate_threat_form(request.form)

        if errors:
            for error in errors:
                flash(error, "danger")
            return render_template("add.html", threat=threat, severities=SEVERITIES), 400

        conn = get_db()

        conn.execute(
            "INSERT INTO threats(ip, threat_type, severity) VALUES(?,?,?)",
            (threat["ip"], threat["threat_type"], threat["severity"])
        )

        conn.commit()
        conn.close()

        flash("Threat added successfully.", "success")
        return redirect(url_for("index"))

    return render_template("add.html", threat=None, severities=SEVERITIES)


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
                severities=SEVERITIES
            ), 400

        conn.execute(
            """
            UPDATE threats
            SET ip=?,
                threat_type=?,
                severity=?
            WHERE id=?
            """,
            (updated_threat["ip"], updated_threat["threat_type"], updated_threat["severity"], id)
        )

        conn.commit()
        conn.close()

        flash("Threat updated successfully.", "success")
        return redirect(url_for("index"))

    conn.close()

    return render_template("edit.html", threat=threat, severities=SEVERITIES)


# Search
@app.route("/search")
def search():
    keyword = request.args.get("keyword", "").strip()
    threats = []
    searched = bool(keyword)

    if searched:
        conn = get_db()

        threats = conn.execute(
            """
            SELECT * FROM threats
            WHERE ip LIKE ?
            OR threat_type LIKE ?
            OR severity LIKE ?
            ORDER BY
                CASE severity
                    WHEN 'High' THEN 1
                    WHEN 'Medium' THEN 2
                    ELSE 3
                END,
                id DESC
            """,
            (
                f"%{keyword}%",
                f"%{keyword}%",
                f"%{keyword}%"
            )
        ).fetchall()

        conn.close()

    return render_template("search.html", keyword=keyword, threats=threats, searched=searched)


if __name__ == "__main__":
    app.run(debug=True)
