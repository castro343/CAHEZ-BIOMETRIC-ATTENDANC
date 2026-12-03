import os, sqlite3, hashlib, secrets
from datetime import datetime, timezone
from functools import wraps
from flask import Flask, request, redirect, url_for, session, flash, render_template_string, jsonify
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-this-secret")
DB_PATH = os.environ.get("DATABASE_PATH", "attendance.db")

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS employees(
            id INTEGER PRIMARY KEY AUTOINCREMENT, employee_code TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL, pin_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'employee',
            created_at TEXT NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS attendance(
            id INTEGER PRIMARY KEY AUTOINCREMENT, employee_id INTEGER NOT NULL,
            event TEXT NOT NULL, created_at TEXT NOT NULL,
            FOREIGN KEY(employee_id) REFERENCES employees(id))""")
        if not c.execute("SELECT id FROM employees WHERE employee_code='ADMIN001'").fetchone():
            c.execute("INSERT INTO employees(employee_code,full_name,pin_hash,role,created_at) VALUES(?,?,?,?,?)",
                ("ADMIN001","System Administrator",generate_password_hash("246810"),"admin",now()))
init_db()

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def login_required(fn):
    @wraps(fn)
    def wrapped(*a, **kw):
        if not session.get("employee_id"): return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapped

def current_user():
    with db() as c:
        return c.execute("SELECT * FROM employees WHERE id=?", (session.get("employee_id"),)).fetchone()

BASE = """
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#071522"><title>{{ title }} · CAHEZ BIOATTEND</title>
<style>
:root{--bg:#071522;--panel:#102536;--panel2:#132d40;--cyan:#32d7e8;--text:#effaff;--muted:#9db4c2;--line:#234154;--bad:#ff7373;--good:#65e0ae}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 85% 0%,#12394a 0,transparent 34%),var(--bg);color:var(--text);font:15px system-ui,-apple-system,Segoe UI,sans-serif}
.wrap{width:min(960px,100%);margin:auto;padding:22px 16px 50px}.top{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:28px}
.brand{font-weight:850;letter-spacing:1.4px}.brand span{color:var(--cyan)}.tag{color:var(--muted);font-size:12px}
.card{background:linear-gradient(145deg,var(--panel),#0b1d2b);border:1px solid var(--line);border-radius:20px;padding:22px;margin:14px 0;box-shadow:0 14px 40px #0002}
h1{font-size:clamp(27px,6vw,42px);line-height:1.08;margin:8px 0 12px}h2{font-size:19px;margin:0 0 15px}p{color:var(--muted);line-height:1.6}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}.stat{background:var(--panel2);border:1px solid var(--line);border-radius:15px;padding:16px}.num{font-size:28px;font-weight:800;color:var(--cyan)}
label{display:block;color:var(--muted);font-size:13px;margin:13px 0 6px}input{width:100%;padding:14px;border-radius:12px;border:1px solid var(--line);background:#081a28;color:var(--text);font-size:16px;outline:none}input:focus{border-color:var(--cyan)}
button,.btn{display:inline-block;border:0;border-radius:12px;padding:13px 17px;background:var(--cyan);color:#06202a;font-weight:800;font-size:14px;text-decoration:none;cursor:pointer;margin:8px 6px 0 0}.secondary{background:#1a394c;color:var(--text);border:1px solid var(--line)}.danger{background:#512b36;color:#ffe5e5}
.row{display:flex;flex-wrap:wrap;align-items:center;gap:8px}.notice{padding:12px 14px;border-radius:12px;background:#18384a;color:#dffaff;margin:12px 0}.error{background:#482b34;color:#ffe1e1}.small{font-size:12px;color:var(--muted)}table{width:100%;border-collapse:collapse;font-size:13px}td,th{text-align:left;padding:11px 8px;border-bottom:1px solid var(--line)}th{color:var(--muted)}
a{color:var(--cyan)}.pill{border:1px solid var(--line);border-radius:30px;padding:5px 10px;font-size:11px;color:var(--cyan)}
@media(max-width:520px){.card{padding:17px}.wrap{padding:16px 13px 35px}td,th{padding:9px 5px;font-size:12px}}
</style></head><body><main class="wrap"><header class="top"><div><div class="brand">CAHEZ <span>TECHNOLOGIES</span></div><div class="tag">BIOATTEND · SMART ATTENDANCE</div></div>{% if user %}<div class="row"><span class="pill">{{ user['role']|upper }}</span><a class="small" href="/logout">Sign out</a></div>{% endif %}</header>
{% with messages=get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="notice {{'error' if cat=='error' else ''}}">{{msg}}</div>{% endfor %}{% endwith %}
{{ content|safe }}<footer class="small" style="text-align:center;margin-top:30px">CAHEZ BIOATTEND · Prototype build · Secure your account PIN</footer></main></body></html>
"""

def page(title, content, user=None, **kwargs):
    return render_template_string(BASE, title=title, content=render_template_string(content, user=user, **kwargs), user=user)

@app.get("/health")
def health(): return jsonify(status="ok", service="CAHEZ BIOATTEND")

@app.get("/")
def home():
    if session.get("employee_id"): return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method=="POST":
        code=request.form.get("code","").strip().upper()
        name=request.form.get("name","").strip()
        pin=request.form.get("pin","")
        if len(code)<3 or len(name)<2 or not pin.isdigit() or len(pin)<6:
            flash("Enter an employee code, full name and a PIN of at least 6 digits.","error")
        else:
            try:
                with db() as c:
                    c.execute("INSERT INTO employees(employee_code,full_name,pin_hash,role,created_at) VALUES(?,?,?,?,?)",
                        (code,name,generate_password_hash(pin),"employee",now()))
                flash("Account created. Sign in to continue.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError: flash("That employee code is already registered.","error")
    content="""<section class="card"><span class="pill">NEW EMPLOYEE</span><h1>Create your account</h1><p>Register a staff profile to start recording attendance.</p>
<form method="post"><label>Employee ID / code</label><input name="code" placeholder="e.g. CAH001" required maxlength="24">
<label>Full name</label><input name="name" placeholder="Your full name" required maxlength="80">
<label>Create 6+ digit PIN</label><input name="pin" type="password" inputmode="numeric" minlength="6" required>
<button type="submit">Create account</button></form><p><a href="/login">Already registered? Sign in</a></p></section>"""
    return page("Register",content)

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        code=request.form.get("code","").strip().upper(); pin=request.form.get("pin","")
        with db() as c: employee=c.execute("SELECT * FROM employees WHERE employee_code=?",(code,)).fetchone()
        if employee and check_password_hash(employee["pin_hash"],pin):
            session.clear(); session["employee_id"]=employee["id"]
            return redirect(url_for("dashboard"))
        flash("Incorrect employee code or PIN.","error")
    content="""<section class="card"><span class="pill">ATTENDANCE PORTAL</span><h1>Your workday, <span style="color:var(--cyan)">verified.</span></h1><p>Sign in to record your attendance and review your recent activity.</p>
<form method="post"><label>Employee ID</label><input name="code" placeholder="Enter employee code" required autocomplete="username">
<label>PIN</label><input name="pin" type="password" inputmode="numeric" placeholder="Your secure PIN" required autocomplete="current-password">
<button type="submit">Sign in</button></form><p><a href="/register">Create employee account</a></p>
<div class="notice"><b>Admin demo access</b><br>Employee ID: ADMIN001<br>PIN: 246810<br><span class="small">Change this demo credential before using real employee data.</span></div></section>"""
    return page("Sign in",content)

@app.get("/dashboard")
@login_required
def dashboard():
    user=current_user()
    with db() as c:
        events=c.execute("SELECT * FROM attendance WHERE employee_id=? ORDER BY id DESC LIMIT 12",(user["id"],)).fetchall()
        today=datetime.now(timezone.utc).date().isoformat()
        count=c.execute("SELECT COUNT(*) n FROM attendance WHERE employee_id=? AND substr(created_at,1,10)=?",(user["id"],today)).fetchone()["n"]
        last=events[0]["event"] if events else None
        employees=c.execute("SELECT COUNT(*) n FROM employees WHERE role='employee'").fetchone()["n"]
        recent=c.execute("SELECT a.event,a.created_at,e.full_name,e.employee_code FROM attendance a JOIN employees e ON e.id=a.employee_id ORDER BY a.id DESC LIMIT 15").fetchall() if user["role"]=="admin" else []
    rows="".join(f"<tr><td>{e['event'].replace('_',' ').title()}</td><td>{e['created_at'].replace('T',' ')[:19]} UTC</td></tr>" for e in events) or "<tr><td colspan='2'>No attendance events yet.</td></tr>"
    admin=f"""<section class="card"><h2>Administrator overview</h2><div class="grid"><div class="stat"><div class="num">{employees}</div><div class="small">Employees</div></div><div class="stat"><div class="num">{len(recent)}</div><div class="small">Recent events shown</div></div></div><h2 style="margin-top:20px">Latest activity</h2><div style="overflow:auto"><table><tr><th>Employee</th><th>ID</th><th>Event</th><th>Time (UTC)</th></tr>{''.join(f"<tr><td>{e['full_name']}</td><td>{e['employee_code']}</td><td>{e['event'].replace('_',' ').title()}</td><td>{e['created_at'].replace('T',' ')[:19]}</td></tr>" for e in recent) or '<tr><td colspan=4>No events recorded.</td></tr>'}</table></div></section>""" if user["role"]=="admin" else ""
    content=f"""<section class="card"><span class="pill">PERSONAL DASHBOARD</span><h1>Hello, {user['full_name'].split()[0]}.</h1><p>Employee ID: <b>{user['employee_code']}</b> · Today is {datetime.now(timezone.utc).strftime('%d %b %Y')} (UTC)</p>
<div class="grid"><div class="stat"><div class="num">{count}</div><div class="small">Events today</div></div><div class="stat"><div class="num">{(last or '—').replace('_',' ').title()}</div><div class="small">Last recorded event</div></div></div>
<form method="post" action="/clock/in" class="row"><button type="submit">Clock in</button></form><form method="post" action="/clock/out" class="row"><button class="secondary" type="submit">Clock out</button></form>
<p class="small">Prototype currently records authenticated attendance events. Camera-based face matching and device biometric verification are not enabled yet.</p></section>
<section class="card"><h2>Your recent attendance</h2><div style="overflow:auto"><table><tr><th>Event</th><th>Recorded time</th></tr>{rows}</table></div></section>{admin}"""
    return page("Dashboard",content,user=user)

@app.post("/clock/<event>")
@login_required
def clock(event):
    if event not in ("in","out"): return "Not found",404
    user=current_user(); event_name="clock_in" if event=="in" else "clock_out"
    with db() as c:
        previous=c.execute("SELECT event FROM attendance WHERE employee_id=? ORDER BY id DESC LIMIT 1",(user["id"],)).fetchone()
        if previous and previous["event"]==event_name:
            flash("You've already recorded that action. Record the opposite action first.","error")
        else:
            c.execute("INSERT INTO attendance(employee_id,event,created_at) VALUES(?,?,?)",(user["id"],event_name,now()))
            flash("Clock "+("in" if event=="in" else "out")+" recorded successfully.")
    return redirect(url_for("dashboard"))

@app.get("/logout")
def logout():
    session.clear(); return redirect(url_for("login"))

@app.errorhandler(500)
def server_error(e):
    return page("Error","<section class='card'><h1>Something went wrong</h1><p>Please refresh and try again.</p><a href='/'>Return home</a></section>"),500

if __name__=="__main__": app.run(host="0.0.0.0",port=int(os.environ.get("PORT",5000)))
