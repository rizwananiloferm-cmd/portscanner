
from flask import (
    Flask, request, render_template_string,
    redirect, url_for, send_file, flash
)
import socket
import sqlite3
import io
import csv
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

app = Flask(__name__)
app.secret_key = "netguard-local-development-key"

DB = "netguard.db"

# ---------------- DATABASE ----------------

def database():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT,
            start_port INTEGER,
            end_port INTEGER,
            open_count INTEGER,
            details TEXT,
            created_at TEXT
        )
    """)
    conn.commit()
    return conn


# ---------------- PORT SERVICES ----------------

SERVICES = {
    20: "FTP Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "Microsoft RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    5432: "PostgreSQL",
    5000: "Flask Development",
    8080: "HTTP Alternative"
}


# ---------------- SCANNER ----------------
# Development version: localhost only.

def check_port(port):
    try:
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as sock:

            sock.settimeout(0.4)

            result = sock.connect_ex(("127.0.0.1", port))

            if result == 0:
                return {
                    "port": port,
                    "service": SERVICES.get(
                        port, "Unknown Service"
                    ),
                    "status": "OPEN"
                }

    except OSError:
        pass

    return None


def scan_ports(start, end):
    results = []

    with ThreadPoolExecutor(max_workers=20) as executor:
        for result in executor.map(
            check_port,
            range(start, end + 1)
        ):
            if result:
                results.append(result)

    return results


# ---------------- HTML DESIGN ----------------

HTML = """
<!DOCTYPE html>
<html>
<head>
<title>NetGuard | Port Scanner</title>

<meta name="viewport" content="width=device-width, initial-scale=1">

<style>

* {
    margin:0;
    padding:0;
    box-sizing:border-box;
}

body {
    background:#080f1c;
    color:#e5edf7;
    font-family:Arial,sans-serif;
}

.sidebar {
    position:fixed;
    width:235px;
    height:100vh;
    background:#101b2d;
    padding:28px 18px;
    border-right:1px solid #24334a;
}

.logo {
    color:#00e5bd;
    font-size:25px;
    font-weight:bold;
    margin-bottom:45px;
}

.sidebar a {
    display:block;
    padding:15px;
    color:#a9b9cd;
    text-decoration:none;
    border-radius:8px;
    margin-bottom:10px;
}

.sidebar a:hover,
.sidebar a.active {
    background:#173a42;
    color:#00e5bd;
}

.main {
    margin-left:235px;
    padding:35px;
}

.topbar {
    display:flex;
    justify-content:space-between;
    align-items:center;
    margin-bottom:35px;
    flex-wrap:wrap;
    gap:15px;
}

.status {
    color:#00e5bd;
    background:#12352f;
    padding:10px 16px;
    border-radius:20px;
}

.heading {
    font-size:29px;
    margin-bottom:10px;
}

.subtitle {
    color:#899bb2;
    margin-bottom:30px;
    line-height:1.6;
}

.cards {
    display:grid;
    grid-template-columns:repeat(auto-fit,minmax(190px,1fr));
    gap:20px;
    margin-bottom:30px;
}

.card {
    background:#111f33;
    border:1px solid #253850;
    border-radius:12px;
    padding:25px;
}

.card h3 {
    color:#8ea2bb;
    font-size:14px;
    margin-bottom:18px;
}

.number {
    font-size:32px;
    font-weight:bold;
    color:#00e5bd;
}

.panel {
    background:#111f33;
    border:1px solid #253850;
    border-radius:12px;
    padding:25px;
    margin-bottom:25px;
}

.panel h2 {
    margin-bottom:20px;
}

input {
    background:#091423;
    color:white;
    border:1px solid #30465f;
    padding:13px;
    width:100%;
    border-radius:7px;
    margin:10px 0 20px;
}

label {
    color:#aabbd0;
}

button,.btn {
    background:#00c9a7;
    border:0;
    color:#06151b;
    padding:13px 22px;
    border-radius:7px;
    font-weight:bold;
    cursor:pointer;
    text-decoration:none;
    display:inline-block;
}

button:hover,.btn:hover {
    background:#00e5bd;
}

table {
    width:100%;
    border-collapse:collapse;
    min-width:500px;
}

th,td {
    padding:16px;
    text-align:left;
    border-bottom:1px solid #293b52;
}

th {
    color:#00e5bd;
}

.open {
    color:#00e5bd;
    font-weight:bold;
}

.muted {
    color:#91a2b8;
}

.scroll {
    overflow-x:auto;
}

.alert {
    padding:15px;
    background:#3a2929;
    color:#ffaaaa;
    border-radius:8px;
    margin-bottom:20px;
}

.empty {
    color:#8496ac;
    padding:20px;
}

.footer {
    margin-top:40px;
    color:#60748c;
    text-align:center;
    font-size:13px;
}

@media(max-width:700px) {
    .sidebar {
        position:relative;
        width:100%;
        height:auto;
    }

    .sidebar a {
        display:inline-block;
    }

    .main {
        margin-left:0;
        padding:20px;
    }
}

</style>
</head>

<body>

<aside class="sidebar">

<div class="logo">🛡 NETGUARD</div>

<a href="/" class="{{ 'active' if page == 'dashboard' else '' }}">
Dashboard
</a>

<a href="/scanner" class="{{ 'active' if page == 'scanner' else '' }}">
Port Scanner
</a>

<a href="/history" class="{{ 'active' if page == 'history' else '' }}">
Scan History
</a>

<a href="/about" class="{{ 'active' if page == 'about' else '' }}">
About Project
</a>

</aside>

<main class="main">

<div class="topbar">
    <div>
        <h2>Network Security Center</h2>
        <p class="muted">NetGuard monitoring system</p>
    </div>

    <div class="status">● Local Scanner</div>
</div>

{% with messages = get_flashed_messages() %}
{% for message in messages %}
<div class="alert">{{ message }}</div>
{% endfor %}
{% endwith %}

{% if page == 'dashboard' %}

<h1 class="heading">Dashboard Overview</h1>

<p class="subtitle">
Monitor your local computer's TCP port activity.
</p>

<div class="cards">

<div class="card">
<h3>TOTAL SCANS</h3>
<div class="number">{{ total }}</div>
</div>

<div class="card">
<h3>LATEST OPEN PORTS</h3>
<div class="number">{{ latest_open }}</div>
</div>

<div class="card">
<h3>LAST SCAN</h3>
<div class="number" style="font-size:17px">
{{ last_scan }}
</div>
</div>

</div>

<div class="panel">
<h2>Quick Actions</h2>
<p class="subtitle">
Start a TCP port scan on your own computer.
</p>
<a class="btn" href="/scanner">Open Scanner →</a>
</div>

<div class="panel">
<h2>Recent Scan Activity</h2>

<div class="scroll">
<table>
<tr>
<th>ID</th>
<th>Target</th>
<th>Open Ports</th>
<th>Date</th>
</tr>

{% for item in history %}
<tr>
<td>{{ item.id }}</td>
<td>{{ item.target }}</td>
<td>{{ item.open_count }}</td>
<td>{{ item.created_at }}</td>
</tr>
{% else %}
<tr><td colspan="4">No scans available.</td></tr>
{% endfor %}
</table>
</div>
</div>

{% elif page == 'scanner' %}

<h1 class="heading">TCP Port Scanner</h1>

<p class="subtitle">
Scan localhost only in this development version.
</p>

<div class="panel">

<h2>Configure Scan</h2>

<form method="POST" action="/scanner">

<label>Target</label>
<input value="127.0.0.1" disabled>

<label>Starting Port</label>
<input type="number" name="start"
value="1" min="1" max="1024" required>

<label>Ending Port</label>
<input type="number" name="end"
value="1024" min="1" max="1024" required>

<button type="submit">START SCANNING</button>

</form>
</div>

{% if results is not none %}

<div class="panel">
<h2>Scan Results</h2>

<p class="subtitle">
{{ results|length }} open TCP ports detected.
</p>

<div class="scroll">
<table>
<tr>
<th>Port</th>
<th>Service</th>
<th>Status</th>
</tr>

{% for item in results %}
<tr>
<td>{{ item.port }}</td>
<td>{{ item.service }}</td>
<td class="open">{{ item.status }}</td>
</tr>
{% else %}
<tr><td colspan="3">No open ports found.</td></tr>
{% endfor %}
</table>
</div>

<a href="/report/{{ scan_id }}" class="btn">
Download Report
</a>

</div>
{% endif %}

{% elif page == 'history' %}

<h1 class="heading">Scan History</h1>

<p class="subtitle">
Previous local scan records.
</p>

<div class="panel">
<div class="scroll">
<table>
<tr>
<th>ID</th>
<th>Target</th>
<th>Start Port</th>
<th>End Port</th>
<th>Open Ports</th>
<th>Date</th>
</tr>

{% for item in history %}
<tr>
<td>{{ item.id }}</td>
<td>{{ item.target }}</td>
<td>{{ item.start_port }}</td>
<td>{{ item.end_port }}</td>
<td>{{ item.open_count }}</td>
<td>{{ item.created_at }}</td>
</tr>
{% else %}
<tr><td colspan="6">No history found.</td></tr>
{% endfor %}
</table>
</div>
</div>

{% elif page == 'about' %}

<h1 class="heading">About NetGuard</h1>

<p class="subtitle">
A web-based network monitoring and port scanning project.
</p>

<div class="panel">
<h2>Project Objectives</h2>
<p class="subtitle">
NetGuard is designed to demonstrate TCP port scanning,
network service identification and scan history management.
</p>

<h3>Technologies Used</h3>
<br>
<p>Python</p><br>
<p>Flask Framework</p><br>
<p>HTML and CSS</p><br>
<p>SQLite Database</p><br>
<p>Socket Programming</p>
</div>

{% endif %}

<div class="footer">
NetGuard | Educational Network Security Project
</div>

</main>
</body>
</html>
"""


# ---------------- ROUTES ----------------

@app.route("/")
def dashboard():

    conn = database()

    history = conn.execute(
        "SELECT * FROM scans ORDER BY id DESC LIMIT 10"
    ).fetchall()

    total = conn.execute(
        "SELECT COUNT(*) FROM scans"
    ).fetchone()[0]

    latest = conn.execute(
        "SELECT * FROM scans ORDER BY id DESC LIMIT 1"
    ).fetchone()

    latest_open = latest["open_count"] if latest else 0
    last_scan = latest["created_at"] if latest else "No scans"

    conn.close()

    return render_template_string(
        HTML,
        page="dashboard",
        history=history,
        total=total,
        latest_open=latest_open,
        last_scan=last_scan
    )


@app.route("/scanner", methods=["GET", "POST"])
def scanner():

    results = None
    scan_id = None

    if request.method == "POST":

        try:
            start = int(request.form["start"])
            end = int(request.form["end"])

            if not (1 <= start <= end <= 1024):
                raise ValueError

            results = scan_ports(start, end)

            details = "\n".join(
                f"{item['port']} - {item['service']}"
                for item in results
            )

            conn = database()

            cursor = conn.execute("""
                INSERT INTO scans
                (target,start_port,end_port,open_count,details,created_at)
                VALUES (?,?,?,?,?,?)
            """, (
                "127.0.0.1",
                start,
                end,
                len(results),
                details,
                datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            ))

            scan_id = cursor.lastrowid

            conn.commit()
            conn.close()

        except (ValueError, KeyError):
            flash("Invalid port range. Please use ports 1 to 1024.")
            return redirect(url_for("scanner"))

    return render_template_string(
        HTML,
        page="scanner",
        results=results,
        scan_id=scan_id
    )


@app.route("/history")
def history():

    conn = database()

    records = conn.execute(
        "SELECT * FROM scans ORDER BY id DESC"
    ).fetchall()

    conn.close()

    return render_template_string(
        HTML,
        page="history",
        history=records
    )


@app.route("/about")
def about():

    return render_template_string(
        HTML,
        page="about"
    )


# ---------------- REPORT DOWNLOAD ----------------

@app.route("/report/<int:scan_id>")
def report(scan_id):

    conn = database()

    record = conn.execute(
        "SELECT * FROM scans WHERE id = ?",
        (scan_id,)
    ).fetchone()

    conn.close()

    if not record:
        return "Report not found", 404

    report_text = f"""
NETGUARD NETWORK SCAN REPORT
================================

Target: {record['target']}
Scan ID: {record['id']}
Start Port: {record['start_port']}
End Port: {record['end_port']}
Open Ports: {record['open_count']}
Date: {record['created_at']}

OPEN PORT DETAILS
================================

{record['details']}

================================
Educational security report.
"""

    file = io.BytesIO(report_text.encode("utf-8"))
    file.seek(0)

    return send_file(
        file,
        as_attachment=True,
        download_name=f"netguard_report_{scan_id}.txt",
        mimetype="text/plain"
    )


# ---------------- RUN APPLICATION ----------------

if __name__ == "__main__":

    database()

    print("=" * 45)
    print("       NETGUARD PORT SCANNER")
    print("=" * 45)
    print("Server: http://127.0.0.1:5000")
    print("Target: Localhost only")
    print("=" * 45)

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
