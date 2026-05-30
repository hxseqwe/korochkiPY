import sqlite3, re
from functools import wraps
from flask import Flask, g, request, render_template, redirect, session
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime

app = Flask(__name__)
app.secret_key = "secret_key"
DB = "app.db"

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB, timeout=5)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(e):
    db = g.pop("db", None)
    if db: db.close()

def init_db():
    db = get_db()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        login TEXT UNIQUE NOT NULL, password TEXT NOT NULL,
        fio TEXT NOT NULL, phone TEXT NOT NULL, email TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL, course TEXT NOT NULL,
        date TEXT NOT NULL, pay TEXT NOT NULL,
        status TEXT DEFAULT "новая",
        review TEXT, 
        rating INTEGER,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    """)
    db.commit()

def auth_required(role):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if role not in session: return redirect("/login")
            return f(*args, **kwargs)
        return decorated
    return decorator

@app.route("/register", methods=["GET", "POST"])
def register():
    err = ""
    if request.method == "POST":
        l, p, f, ph, e = [request.form.get(k, "").strip() for k in ("login", "password", "fio", "phone", "email")]
        
        if l.lower() == "admin": 
            err = "логин 'админ' зарезервирован для системы"
        else:
            try:
                db = get_db()
                db.execute("INSERT INTO users (login,password,fio,phone,email) VALUES (?,?,?,?,?)",
                           (l, generate_password_hash(p), f, ph, e))
                db.commit()
                return redirect("/login")
            except sqlite3.IntegrityError:
                err = "такой логин уже существует"
    return render_template("register.html", err=err)

@app.route("/")
def index():
    return redirect("/admin") if "admin" in session else redirect("/requests") if "user" in session else redirect("/login")

@app.route("/login", methods=["GET", "POST"])
def login():
    err = ""
    if request.method == "POST":
        l, p = request.form.get("login", "").strip(), request.form.get("password", "").strip()
        if l == "admin" and p == "123123123":
            session.clear()
            session["admin"] = True
            return redirect("/admin")
        r = get_db().execute("SELECT id, password FROM users WHERE login=?", (l,)).fetchone()
        if r and check_password_hash(r["password"], p):
            session.clear()
            session["user"] = r["id"]
            return redirect("/requests")
        err = "неверный логин или пароль"
    return render_template("login.html", err=err)

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

@app.route("/create", methods=["GET","POST"])
@auth_required("user")
def create_requests():
    db, err = get_db(), ""
    if request.method == "POST":
        c, d_str, p = [request.form.get(k, "").strip() for k in ("course", "date", "pay")]
        try:
            if datetime.strptime(d_str, "%Y-%m-%d").date() < datetime.today().date(): err = "Дата не может быть в прошлом"
        except ValueError: err = "Некорректная дата"
        if p not in ["Наличными", "Перевод по номеру"]: err = "Некорректный способ оплаты"
        if not c: err = "Выберите курс"

        if not err:
            db.execute("INSERT INTO requests(user_id, course, date, pay) VALUES(?,?,?,?)", (session["user"], c, d_str, p))
            db.commit()
            return redirect("/requests")
    u = db.execute("SELECT * FROM users WHERE id=?", (session["user"],)).fetchone()
    return render_template("create.html", user=u, err=err)

@app.route("/requests")
@auth_required("user")
def view_requests():
    db, uid = get_db(), session["user"]
    u = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    reqs = db.execute("SELECT * FROM requests WHERE user_id=?", (uid,)).fetchall()
    today = datetime.today().strftime("%Y-%m-%d")
    return render_template("requests.html", user=u, requests=reqs, today=today)

@app.route("/admin")
@auth_required("admin")
def admin_panel():
    reqs = get_db().execute("SELECT r.*, u.fio FROM requests r JOIN users u ON r.user_id = u.id").fetchall()
    return render_template("admin.html", requests=reqs)

@app.route("/request/review/<int:req_id>", methods=["POST"])
@auth_required("user")
def leave_review(req_id):
    review = request.form.get("review", "").strip()
    rating = request.form.get("rating")
    
    db = get_db()
    db.execute("UPDATE requests SET review = ?, rating = ? WHERE id = ? AND user_id = ?", 
               (review, rating, req_id, session["user"]))
    db.commit()
    return redirect("/requests")

@app.route("/admin/status/<int:req_id>", methods=["POST"])
@auth_required("admin")
def update_status(req_id):
    s = request.form.get("status")
    if s in ["на рассмотрении", "подтверждена", "отклонена"]:
        db = get_db()
        db.execute("UPDATE requests SET status = ? WHERE id = ?", (s, req_id))
        db.commit()
    return redirect("/admin")

@app.route("/admin/delete/<int:req_id>", methods=["POST"])
@auth_required("admin")
def delete_request(req_id):
    db = get_db()
    db.execute("DELETE FROM requests WHERE id = ?", (req_id,))
    db.commit()
    return redirect("/admin")

if __name__ == "__main__":
    with app.app_context():
        init_db()
    app.run(debug=True)