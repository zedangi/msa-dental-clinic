"""MSA Dental Clinic - Mobile PWA & Web Backend (Python standard library only).
Run:  python3 server.py   then open http://localhost:8000
Patient App:    http://localhost:8000/
Student Portal: http://localhost:8000/student
Admin Panel:    http://localhost:8000/admin"""
import json, os, re, sqlite3, secrets, hashlib, hmac, time, datetime, base64
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse, parse_qs

BASE = Path(__file__).parent.resolve()
STATIC = (BASE / "static").resolve()
DB = os.environ.get("DB_PATH", str(BASE / "clinic.db"))
IMG_DIR = Path(DB).resolve().parent / "case_images"
PORT = int(os.environ.get("PORT", 8000))
SLOTS = ["09:00", "10:00", "11:00", "12:00", "13:00", "14:00", "15:00"]
SERVICES = {"checkup", "cleaning", "filling", "xray", "consult"}
STATUSES = {"pending", "confirmed", "completed", "cancelled"}
CASE_STATUSES = {"submitted", "approved", "needs_changes"}
ROLES = {"admin", "student"}
PHONE = re.compile(r"^\+?[0-9\s-]{7,15}$")
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
USERNAME = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")
MAX_IMG = 2 * 1024 * 1024
SESSIONS, FAILS = {}, {}

def q(sql, args=()):
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    try:
        cur = c.execute(sql, args); rows = cur.fetchall(); c.commit()
        return rows, cur.lastrowid
    finally:
        c.close()

def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()
    return f"{salt}${h}"

def check_pw(pw, stored):
    return hmac.compare_digest(hash_pw(pw, stored.split("$")[0]), stored)

def norm_phone(p):
    d = re.sub(r"\D", "", str(p))
    if d.startswith("20") and len(d) >= 12: d = "0" + d[2:]
    return d

def init():
    IMG_DIR.mkdir(parents=True, exist_ok=True)
    q("""CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT)""")
    cols = {r[1] for r in q("PRAGMA table_info(users)")[0]}
    if "active" not in cols: q("ALTER TABLE users ADD COLUMN active INTEGER DEFAULT 1")
    if "full_name" not in cols: q("ALTER TABLE users ADD COLUMN full_name TEXT DEFAULT ''")
    if "block_reason" not in cols: q("ALTER TABLE users ADD COLUMN block_reason TEXT DEFAULT ''")
    if "created" not in cols: q("ALTER TABLE users ADD COLUMN created TEXT")
    q("""CREATE TABLE IF NOT EXISTS appointments(id INTEGER PRIMARY KEY, name TEXT, phone TEXT, email TEXT,
         service TEXT, date TEXT, time TEXT, notes TEXT, status TEXT DEFAULT 'pending',
         created TEXT DEFAULT CURRENT_TIMESTAMP)""")
    q("CREATE UNIQUE INDEX IF NOT EXISTS slot_taken ON appointments(date,time) WHERE status!='cancelled'")
    q("""CREATE TABLE IF NOT EXISTS blocked(id INTEGER PRIMARY KEY, phone TEXT UNIQUE, name TEXT, reason TEXT,
         created TEXT DEFAULT CURRENT_TIMESTAMP)""")
    q("""CREATE TABLE IF NOT EXISTS cases(id INTEGER PRIMARY KEY, student_id INTEGER, student_name TEXT, student_code TEXT,
         patient_ref TEXT, age INTEGER, tooth TEXT, treatment TEXT, case_date TEXT, description TEXT, image TEXT,
         status TEXT DEFAULT 'submitted', supervisor_note TEXT DEFAULT '',
         created TEXT DEFAULT CURRENT_TIMESTAMP)""")
    if not q("SELECT 1 FROM users")[0]:
        pw = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(9)
        q("INSERT INTO users(username,password,role,full_name,active) VALUES('admin',?,'admin','Administrator',1)", (hash_pw(pw),))
        print(f"\n*** Admin account created -> username: admin   password: {pw}\n*** Save it now; it is shown only once.\n")

def validate(d):
    name, phone = str(d.get("name", "")).strip(), str(d.get("phone", "")).strip()
    email, notes = str(d.get("email", "")).strip(), str(d.get("notes", "")).strip()[:500]
    if not 2 <= len(name) <= 80: return None, "Invalid name"
    if not PHONE.match(phone): return None, "Invalid phone"
    if email and not EMAIL.match(email): return None, "Invalid email"
    if d.get("service") not in SERVICES: return None, "Invalid service"
    if d.get("time") not in SLOTS: return None, "Invalid time"
    try: day = datetime.date.fromisoformat(str(d.get("date")))
    except ValueError: return None, "Invalid date"
    if day < datetime.date.today(): return None, "Date is in the past"
    if day.weekday() in (4, 5): return None, "Clinic is closed Friday and Saturday"
    return (name, phone, email, d["service"], day.isoformat(), d["time"], notes), None

def sniff_image(b):
    if b[:8] == b"\x89PNG\r\n\x1a\n": return ".png"
    if b[:3] == b"\xff\xd8\xff": return ".jpg"
    if b[:4] == b"RIFF" and b[8:12] == b"WEBP": return ".webp"
    return None

def validate_case(d):
    sname = str(d.get("student_name", "")).strip()[:80]
    scode = str(d.get("student_code", "")).strip()[:30]
    ref = str(d.get("patient_ref", "")).strip()[:40]
    tooth = str(d.get("tooth", "")).strip()[:20]
    treat = str(d.get("treatment", "")).strip()[:80]
    desc = str(d.get("description", "")).strip()[:2000]
    if len(sname) < 2: return None, "Student full name is required"
    if not USERNAME.match(scode): return None, "Valid Student ID required (3-30 letters, digits, . _ -)"
    if len(ref) < 1: return None, "Patient code/initials required (do NOT use the full name)"
    if len(treat) < 2: return None, "Treatment is required"
    if len(desc) < 10: return None, "Please describe the case (at least 10 characters)"
    age = d.get("age")
    if age in (None, ""): age = None
    else:
        try: age = int(age)
        except (TypeError, ValueError): return None, "Invalid age"
        if not 0 <= age <= 120: return None, "Invalid age"
    cd = str(d.get("case_date") or datetime.date.today().isoformat())
    try: cd = datetime.date.fromisoformat(cd).isoformat()
    except ValueError: return None, "Invalid date"
    img = None
    raw = d.get("image")
    if raw:
        try: data = base64.b64decode(str(raw).split(",", 1)[-1], validate=True)
        except Exception: return None, "Invalid image data"
        if len(data) > MAX_IMG: return None, "Image too large (max 2 MB)"
        ext = sniff_image(data)
        if not ext: return None, "Image must be PNG, JPG or WEBP"
        img = (data, ext)
    return (sname, scode, ref, age, tooth, treat, cd, desc, img), None

class H(BaseHTTPRequestHandler):
    def reply(self, code, data, ctype="application/json", extra=None):
        body = json.dumps(data).encode() if ctype == "application/json" else data
        self.send_response(code)
        self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff"); self.send_header("Cache-Control", "no-store" if ctype == "application/json" else "no-cache")
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)

    def json_body(self, limit=10_000):
        try:
            n = int(self.headers.get("Content-Length", 0))
            if n > limit: return {}
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception: return {}

    def token(self): return self.headers.get("Authorization", "").replace("Bearer ", "")

    def user(self):
        s = SESSIONS.get(self.token())
        if not s or s["exp"] < time.time(): return None
        rows = q("SELECT id,username,full_name,role,active FROM users WHERE id=?", (s["uid"],))[0]
        if not rows or rows[0]["active"] != 1:
            SESSIONS.pop(self.token(), None); return None
        return dict(rows[0])

    def need_admin(self):
        u = self.user()
        if not u: self.reply(401, {"error": "Login required"}); return None
        if u["role"] != "admin": self.reply(403, {"error": "Not allowed"}); return None
        return u

    def do_GET(self):
        u = urlparse(self.path); p = u.path
        if p == "/api/slots":
            d = parse_qs(u.query).get("date", [""])[0]
            try: datetime.date.fromisoformat(d)
            except ValueError: return self.reply(400, {"error": "Invalid date"})
            taken = {r[0] for r in q("SELECT time FROM appointments WHERE date=? AND status!='cancelled'", (d,))[0]}
            return self.reply(200, {"slots": [s for s in SLOTS if s not in taken]})
        if p == "/api/me":
            me = self.need_admin()
            return me and self.reply(200, me)
        if p == "/api/appointments":
            if not self.need_admin(): return
            bl = {r["phone"] for r in q("SELECT phone FROM blocked")[0]}
            out = []
            for r in q("SELECT * FROM appointments ORDER BY date,time")[0]:
                r = dict(r); r["blocked"] = norm_phone(r["phone"]) in bl; out.append(r)
            return self.reply(200, out)
        if p == "/api/blocked":
            if not self.need_admin(): return
            return self.reply(200, [dict(r) for r in q("SELECT * FROM blocked ORDER BY id DESC")[0]])
        if p == "/api/users":
            if not self.need_admin(): return
            rows = q("""SELECT u.id,u.username,u.full_name,u.role,u.active,u.block_reason,u.created,
                        (SELECT COUNT(*) FROM cases c WHERE LOWER(c.student_code)=LOWER(u.username)) cases
                        FROM users u ORDER BY u.id""")[0]
            return self.reply(200, [dict(r) for r in rows])
        if p == "/api/cases":
            me = self.user()
            if me and me["role"] == "admin":
                rows = q("SELECT * FROM cases ORDER BY id DESC")[0]
            else:
                sid = str(parse_qs(u.query).get("student_id", [""])[0]).strip()
                if not sid: return self.reply(400, {"error": "Enter your Student ID"})
                rows = q("SELECT * FROM cases WHERE LOWER(student_code)=LOWER(?) ORDER BY id DESC", (sid,))[0]
            out = []
            for r in rows:
                r = dict(r); r["has_image"] = bool(r.pop("image")); out.append(r)
            return self.reply(200, out)
        m = re.fullmatch(r"/api/cases/(\d+)/image", p)
        if m:
            me = self.user()
            sid = str(parse_qs(u.query).get("student_id", [""])[0]).strip()
            r = q("SELECT student_code,image FROM cases WHERE id=?", (int(m[1]),))[0]
            if not r or not r[0]["image"]: return self.reply(404, {"error": "Not found"})
            if not ((me and me["role"] == "admin") or (sid and sid.lower() == str(r[0]["student_code"]).lower())):
                return self.reply(403, {"error": "Not allowed"})
            f = IMG_DIR / Path(r[0]["image"]).name
            if not f.is_file(): return self.reply(404, {"error": "Not found"})
            ct = {".png": "image/png", ".jpg": "image/jpeg", ".webp": "image/webp"}[f.suffix]
            return self.reply(200, f.read_bytes(), ct, {"Cache-Control": "private, max-age=3600"})
        name = {"/": "index.html", "/admin": "admin.html", "/student": "student.html"}.get(p, p.lstrip("/"))
        f = (STATIC / name).resolve()
        if not f.is_relative_to(STATIC) or not f.is_file(): return self.reply(404, {"error": "Not found"})
        ct = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css",
            ".js": "text/javascript; charset=utf-8",
            ".json": "application/manifest+json; charset=utf-8",
            ".svg": "image/svg+xml"
        }.get(f.suffix, "application/octet-stream")
        self.reply(200, f.read_bytes(), ct)

    def do_POST(self):
        path = urlparse(self.path).path
        d = self.json_body(3_200_000 if path == "/api/cases" else 10_000)
        if path == "/api/appointments":
            vals, err = validate(d)
            if err: return self.reply(400, {"error": err})
            if q("SELECT 1 FROM blocked WHERE phone=?", (norm_phone(vals[1]),))[0]:
                return self.reply(403, {"error": "Online booking is unavailable for this number. Please call the clinic."})
            try:
                _, rid = q("INSERT INTO appointments(name,phone,email,service,date,time,notes) VALUES(?,?,?,?,?,?,?)", vals)
            except sqlite3.IntegrityError:
                return self.reply(409, {"error": "That time slot was just taken. Please choose another."})
            return self.reply(201, {"id": rid, "status": "pending"})
        if path == "/api/login":
            ip = self.client_address[0]
            if FAILS.get(ip, (0, 0))[0] >= 5 and FAILS[ip][1] > time.time():
                return self.reply(429, {"error": "Too many attempts. Try again in 5 minutes."})
            rows = q("SELECT id,password,role,active,block_reason FROM users WHERE username=?", (str(d.get("username", "")),))[0]
            if rows and check_pw(str(d.get("password", "")), rows[0]["password"]):
                if rows[0]["active"] != 1:
                    return self.reply(403, {"error": f"Account blocked ({rows[0]['block_reason'] or 'Contact admin'})."})
                if rows[0]["role"] != "admin":
                    return self.reply(403, {"error": "Admin access only. Students can upload cases directly at /student"})
                FAILS.pop(ip, None); t = secrets.token_urlsafe(24)
                SESSIONS[t] = {"exp": time.time() + 8 * 3600, "uid": rows[0]["id"]}
                return self.reply(200, {"token": t})
            n = FAILS.get(ip, (0, 0))[0] + 1; FAILS[ip] = (n, time.time() + 300)
            return self.reply(401, {"error": "Wrong username or password"})
        if path == "/api/logout":
            SESSIONS.pop(self.token(), None); return self.reply(200, {"ok": True})
        if path == "/api/users":
            if not self.need_admin(): return
            uname = str(d.get("username", "")).strip()
            fname = str(d.get("full_name", "")).strip()[:80]
            pw = str(d.get("password", ""))
            role = d.get("role", "admin")
            if role not in ROLES: return self.reply(400, {"error": "Invalid role"})
            if not USERNAME.match(uname): return self.reply(400, {"error": "Username: 3-30 letters, digits, . _ -"})
            if len(fname) < 2: return self.reply(400, {"error": "Full name required"})
            if len(pw) < 6: return self.reply(400, {"error": "Password must be at least 6 characters"})
            try:
                q("INSERT INTO users(username,password,role,full_name,active,created) VALUES(?,?,?,?,1,?)",
                  (uname, hash_pw(pw), role, fname, datetime.date.today().isoformat()))
            except sqlite3.IntegrityError:
                return self.reply(409, {"error": "Username already exists"})
            return self.reply(201, {"ok": True})
        if path == "/api/users/block":
            me = self.need_admin()
            if not me: return
            uname = str(d.get("username", "")).strip()
            fname = str(d.get("full_name", "")).strip()[:80] or f"Blocked ({uname})"
            reason = str(d.get("reason", "")).strip()[:200] or "Blocked by admin"
            if not USERNAME.match(uname): return self.reply(400, {"error": "Student ID / Username: 3-30 letters, digits, . _ -"})
            ex = q("SELECT id FROM users WHERE LOWER(username)=LOWER(?)", (uname,))[0]
            if ex:
                if ex[0]["id"] == me["id"]: return self.reply(400, {"error": "You cannot block your own account"})
                q("UPDATE users SET active=0, block_reason=? WHERE id=?", (reason, ex[0]["id"]))
            else:
                q("INSERT INTO users(username,password,role,full_name,active,block_reason,created) VALUES(?,?,'student',?,0,?,?)",
                  (uname, hash_pw(secrets.token_urlsafe(12)), fname, reason, datetime.date.today().isoformat()))
            return self.reply(201, {"ok": True})
        if path == "/api/blocked":
            if not self.need_admin(): return
            ph = norm_phone(d.get("phone", ""))
            if len(ph) < 7: return self.reply(400, {"error": "Invalid phone"})
            name, reason = str(d.get("name", ""))[:80], str(d.get("reason", ""))[:200]
            q("INSERT OR REPLACE INTO blocked(phone,name,reason) VALUES(?,?,?)", (ph, name, reason))
            today = datetime.date.today().isoformat()
            ids = [r["id"] for r in q("SELECT id,phone FROM appointments WHERE date>=? AND status IN('pending','confirmed')", (today,))[0]
                   if norm_phone(r["phone"]) == ph]
            for i in ids: q("UPDATE appointments SET status='cancelled' WHERE id=?", (i,))
            return self.reply(201, {"ok": True, "cancelled": len(ids)})
        if path == "/api/cases":
            vals, err = validate_case(d)
            if err: return self.reply(400, {"error": err})
            sname, scode, ref, age, tooth, treat, cd, desc, img = vals
            ex = q("SELECT id,active,block_reason FROM users WHERE LOWER(username)=LOWER(?)", (scode,))[0]
            if ex:
                if ex[0]["active"] != 1:
                    return self.reply(403, {"error": f"Blocked from uploading ({ex[0]['block_reason'] or 'Contact admin'})."})
                uid = ex[0]["id"]
            else:
                _, uid = q("INSERT INTO users(username,password,role,full_name,active,created) VALUES(?,?,'student',?,1,?)",
                           (scode, hash_pw(secrets.token_urlsafe(12)), sname, datetime.date.today().isoformat()))
            fname = None
            if img:
                fname = secrets.token_hex(16) + img[1]; (IMG_DIR / fname).write_bytes(img[0])
            _, rid = q("""INSERT INTO cases(student_id,student_name,student_code,patient_ref,age,tooth,treatment,case_date,description,image)
                          VALUES(?,?,?,?,?,?,?,?,?,?)""", (uid, sname, scode, ref, age, tooth, treat, cd, desc, fname))
            return self.reply(201, {"id": rid})
        self.reply(404, {"error": "Not found"})

    def do_PATCH(self):
        p = urlparse(self.path).path
        d = self.json_body()
        m = re.fullmatch(r"/api/appointments/(\d+)", p)
        if m:
            if not self.need_admin(): return
            st = d.get("status")
            if st not in STATUSES: return self.reply(400, {"error": "Invalid status"})
            try: q("UPDATE appointments SET status=? WHERE id=?", (st, int(m[1])))
            except sqlite3.IntegrityError: return self.reply(409, {"error": "Slot already re-booked"})
            return self.reply(200, {"ok": True})
        m = re.fullmatch(r"/api/users/(\d+)", p)
        if m:
            me = self.need_admin()
            if not me: return
            uid = int(m[1]); sets, args = [], []
            if "active" in d:
                if uid == me["id"] and not d["active"]: return self.reply(400, {"error": "You cannot block yourself"})
                sets.append("active=?"); args.append(1 if d["active"] else 0)
                sets.append("block_reason=?"); args.append("" if d["active"] else str(d.get("reason", ""))[:200])
            if "role" in d:
                if d["role"] not in ROLES: return self.reply(400, {"error": "Invalid role"})
                if uid == me["id"] and d["role"] != "admin": return self.reply(400, {"error": "You cannot demote yourself"})
                sets.append("role=?"); args.append(d["role"])
            if "password" in d:
                if len(str(d["password"])) < 6: return self.reply(400, {"error": "Password must be at least 6 characters"})
                sets.append("password=?"); args.append(hash_pw(str(d["password"])))
            if not sets: return self.reply(400, {"error": "Nothing to update"})
            q(f"UPDATE users SET {','.join(sets)} WHERE id=?", (*args, uid))
            return self.reply(200, {"ok": True})
        m = re.fullmatch(r"/api/cases/(\d+)", p)
        if m:
            if not self.need_admin(): return
            if d.get("status") not in CASE_STATUSES: return self.reply(400, {"error": "Invalid status"})
            q("UPDATE cases SET status=?, supervisor_note=? WHERE id=?", (d["status"], str(d.get("note", ""))[:500], int(m[1])))
            return self.reply(200, {"ok": True})
        self.reply(404, {"error": "Not found"})

    def do_DELETE(self):
        p = urlparse(self.path).path
        m = re.fullmatch(r"/api/blocked/(\d+)", p)
        if m:
            if not self.need_admin(): return
            q("DELETE FROM blocked WHERE id=?", (int(m[1]),)); return self.reply(200, {"ok": True})
        m = re.fullmatch(r"/api/users/(\d+)", p)
        if m:
            me = self.need_admin()
            if not me: return
            uid = int(m[1])
            if uid == me["id"]: return self.reply(400, {"error": "You cannot delete your own account"})
            q("DELETE FROM users WHERE id=?", (uid,)); return self.reply(200, {"ok": True})
        m = re.fullmatch(r"/api/cases/(\d+)", p)
        if m:
            me = self.user()
            sid = str(parse_qs(urlparse(self.path).query).get("student_id", [""])[0]).strip()
            r = q("SELECT student_code,status,image FROM cases WHERE id=?", (int(m[1]),))[0]
            if not r: return self.reply(404, {"error": "Not found"})
            if not ((me and me["role"] == "admin") or (sid and sid.lower() == str(r[0]["student_code"]).lower() and r[0]["status"] != "approved")):
                return self.reply(403, {"error": "You can only delete your own unapproved cases"})
            if r[0]["image"]: (IMG_DIR / Path(r[0]["image"]).name).unlink(missing_ok=True)
            q("DELETE FROM cases WHERE id=?", (int(m[1]),)); return self.reply(200, {"ok": True})
        self.reply(404, {"error": "Not found"})

    def log_message(self, *a): pass

if __name__ == "__main__":
    init()
    print(f"MSA Dental Clinic App running on http://localhost:{PORT}  (student: /student, admin: /admin)")
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
