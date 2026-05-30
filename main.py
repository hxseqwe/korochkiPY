import sqlite3
import re
from flask import Flask, g, request, render_template, redirect, session
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime

app = Flask (__name__)
app.secret_key = "secret_key"

database = "app.db"

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(database, timeout=5)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    db = get_db()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        login TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        fio TEXT NOT NULL,
        phone TEXT NOT NULL,
        email TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        course TEXT NOT NULL,
        date TEXT NOT NULL,
        pay TEXT NOT NULL,
        status TEXT DEFAULT "новая",
        review TEXT,
        FOREIGN KEY  (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    """)
    db.commit()

@app.route("/register", methods=["GET", "POST"])
def register():
    err = ""
    if request.method == "POST":
        l = request.form["login"].strip()
        p = request.form["password"].strip()
        f = request.form["fio"].strip()
        ph = request.form["phone"].strip()
        e = request.form["email"].strip()

        if l.lower() == "admin":
            err = "логин 'админ' зарезервирован для системы"
        elif not re.fullmatch(r"[A-Za-z0-9]{6,}", l):
            err = "логин минимум 6 символов латиницы и цифр"
        elif len(p) < 8:
            err = "пароль минимум 8 символов"
        elif not re.fullmatch(r"[А-Яа-яЁё ]+", f):
            err = "фио ток кириллица"
        elif not re.fullmatch(r"8\(\d{3}\)\d{3}-\d{2}-\d{2}", ph):
            err = "номер в формате 8(ххх)ххх-хх-хх"
        elif not re.fullmatch(r"[^@]+@[^@]+\.[^@]+", e):
            err = "некоректный емайл"
        else:
            try:
                db = get_db()
                db.execute(
                    "INSERT INTO users (login,password,fio,phone,email) VALUES (?,?,?,?,?)",
                    (l, generate_password_hash(p), f, ph, e)
                )
                db.commit()
                return redirect("/login")
            except sqlite3.IntegrityError:
                err = "такой логин уже существует"

    return render_template("register.html", err=err)

@app.route("/")
def index():
    if "admin" in session:
        return redirect("/admin")
    if "user" in session:
        return redirect("/requests")
    return redirect("/login")

@app.route("/login", methods=["GET", "POST"])
def login():
    err = ""
    if request.method == "POST":
        l = request.form["login"].strip()
        p = request.form["password"].strip()

        if l == "Admin" and p == "123123123":
            session.clear()
            session["admin"] = True
            return redirect("/admin")

        db = get_db()
        r = db.execute("SELECT id, password FROM users WHERE login=?",(l,)).fetchone()

        if r and check_password_hash(r["password"], p):
            session.clear()
            session["user"] = r["id"]
            return redirect("/requests")
        else:
            err = "неверный логин или пароль"
    return render_template("login.html", err=err)

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

@app.route("/create", methods=["GET","POST"])
def create_requests():
    if "user" not in session:
        return redirect("/login")

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (session["user"],)).fetchone()
    err = ""

    if request.method == "POST":
        course = request.form["course"].strip()
        date_str = request.form["date"].strip()
        pay = request.form["pay"].strip()

        try: 
            date_obj = datetime.strptime(date_str, "%Y-%m-%d")
            if date_obj.date() < datetime.today().date():
                err = "Дата не может быть в прошлом"
        except ValueError:
            err = "Некорректная дата"

        if pay not in ["Наличными", "Перевод по номеру"]:
            err = "Некорректный способ оплаты"

        if not course:
            err = "Выберите курс"

        if not err:
            db.execute(
                "INSERT INTO requests(user_id, course, date, pay) VALUES(?,?,?,?)",
                (session["user"], course, date_str, pay)
            )

            db.commit()
            return redirect("/requests")
    return render_template("create.html", user=user, err=err)

@app.route("/requests")
def view_requests():
    if "user" not in session:
        return redirect("/login")

    db = get_db()
    user_id = session["user"]
    user = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    user_requests = db.execute("SELECT * FROM requests WHERE user_id=?", (user_id,)).fetchall()
    return render_template("requests.html", user=user, requests=user_requests)

@app.route("/admin")
def admin_panel():
    if "admin" not in session:
        return redirect("/login")
    db = get_db()
    all_requests = db.execute("""
        SELECT requests.*, users.fio
        FROM requests
        JOIN users ON requests.user_id = users.id
        """).fetchall()
    return render_template("admin.html", requests=all_requests)

@app.route("/admin/status/<int:req_id>", methods=["POST"])
def update_status(req_id):
    if "admin" not in session:
        return redirect("/login")
    
    new_status = request.form.get("status")

    if new_status in ["на рассмотрении", "подтверждена", "отклонена"]:
        db = get_db()
        db.execute("UPDATE requests SET status = ? WHERE id = ?", (new_status, req_id))
        db.commit()

    return redirect("/admin")

@app.route("/admin/delete/<int:req_id>", methods=["POST"])
def delete_request(req_id):
    if "admin" not in session:
        return redirect("/login")

    db = get_db()
    db.execute("DELETE FROM requests WHERE id = ?", (req_id,))
    db.commit()

    return redirect("/admin")

if __name__ == "__main__":
    with app.app_context():
        init_db()
    app.run(debug=True)