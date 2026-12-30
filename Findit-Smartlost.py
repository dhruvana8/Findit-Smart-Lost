import os
import sqlite3
from functools import wraps
from datetime import datetime
from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session, abort
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(_name_)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key")

BASE_DIR = os.path.abspath(os.path.dirname(_file_))
DATABASE = os.path.join(BASE_DIR, "findit.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)


def get_db():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    return db


def init_db():
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'student'
        );

        CREATE TABLE IF NOT EXISTS items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            category TEXT NOT NULL,
            item_type TEXT NOT NULL,
            location TEXT NOT NULL,
            item_date TEXT NOT NULL,
            image TEXT,
            status TEXT NOT NULL DEFAULT 'open',
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS claims (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            item_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            message TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT NOT NULL,
            FOREIGN KEY(item_id) REFERENCES items(id),
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
    """)
    db.commit()
    db.close()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def allowed_file(filename):
    return (
        "." in filename and
        filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


@app.route("/")
def index():
    db = get_db()
    items = db.execute(
        "SELECT items.*, users.name AS owner FROM items "
        "JOIN users ON items.user_id = users.id "
        "WHERE items.status = 'open' ORDER BY items.id DESC LIMIT 6"
    ).fetchall()
    db.close()
    return render_template("index.html", items=items)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not name or not email or not password:
            flash("Please fill in all fields.", "danger")
            return redirect(url_for("register"))

        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
                (name, email, generate_password_hash(password))
            )
            db.commit()
            flash("Registration successful. Please log in.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("That email address is already registered.", "danger")
        finally:
            db.close()

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()
        db.close()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"]
            flash("Welcome back!", "success")
            return redirect(url_for("admin") if user["role"] == "admin"
                            else url_for("dashboard"))

        flash("Invalid email or password.", "danger")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


@app.route("/items")
def items():
    search = request.args.get("search", "").strip()
    category = request.args.get("category", "").strip()
    item_type = request.args.get("type", "").strip()

    query = (
        "SELECT items.*, users.name AS owner FROM items "
        "JOIN users ON items.user_id = users.id WHERE items.status = 'open'"
    )
    params = []

    if search:
        query += " AND (items.title LIKE ? OR items.description LIKE ?)"
        params.extend([f"%{search}%", f"%{search}%"])
    if category:
        query += " AND items.category = ?"
        params.append(category)
    if item_type:
        query += " AND items.item_type = ?"
        params.append(item_type)

    query += " ORDER BY items.id DESC"

    db = get_db()
    all_items = db.execute(query, params).fetchall()
    db.close()

    return render_template("items.html", items=all_items)


@app.route("/report", methods=["GET", "POST"])
@login_required
def report_item():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        category = request.form.get("category", "").strip()
        item_type = request.form.get("item_type", "").strip()
        location = request.form.get("location", "").strip()
        item_date = request.form.get("item_date", "").strip()

        if not all([title, description, category, item_type, location, item_date]):
            flash("Please complete all required fields.", "danger")
            return redirect(url_for("report_item"))

        image_name = None
        uploaded = request.files.get("image")

        if uploaded and uploaded.filename:
            if not allowed_file(uploaded.filename):
                flash("Unsupported image format.", "danger")
                return redirect(url_for("report_item"))
            image_name = secure_filename(uploaded.filename)
            image_name = f"{datetime.now().timestamp()}_{image_name}"
            uploaded.save(os.path.join(UPLOAD_FOLDER, image_name))

        db = get_db()
        db.execute("""
            INSERT INTO items
            (user_id, title, description, category, item_type,
             location, item_date, image, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            session["user_id"], title, description, category,
            item_type, location, item_date, image_name,
            datetime.now().isoformat()
        ))
        db.commit()
        db.close()

        flash("Your item report has been submitted.", "success")
        return redirect(url_for("dashboard"))

    return render_template("report_item.html")


@app.route("/item/<int:item_id>")
def item_details(item_id):
    db = get_db()
    item = db.execute(
        "SELECT items.*, users.name AS owner FROM items "
        "JOIN users ON items.user_id = users.id WHERE items.id = ?",
        (item_id,)
    ).fetchone()
    db.close()

    if item is None:
        abort(404)

    return render_template("item_details.html", item=item)


@app.route("/claim/<int:item_id>", methods=["GET", "POST"])
@login_required
def claim_item(item_id):
    db = get_db()
    item = db.execute(
        "SELECT * FROM items WHERE id = ?", (item_id,)
    ).fetchone()

    if item is None:
        db.close()
        abort(404)

    if item["user_id"] == session["user_id"]:
        db.close()
        flash("You cannot claim your own report.", "warning")
        return redirect(url_for("item_details", item_id=item_id))

    if request.method == "POST":
        message = request.form.get("message", "").strip()
        if not message:
            flash("Please explain why this item belongs to you.", "danger")
        else:
            db.execute(
                "INSERT INTO claims (item_id, user_id, message, created_at) "
                "VALUES (?, ?, ?, ?)",
                (item_id, session["user_id"], message,
                 datetime.now().isoformat())
            )
            db.commit()
            flash("Your claim has been submitted.", "success")
            db.close()
            return redirect(url_for("dashboard"))

    db.close()
    return render_template("claim_item.html", item=item)


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    my_items = db.execute(
        "SELECT * FROM items WHERE user_id = ? ORDER BY id DESC",
        (session["user_id"],)
    ).fetchall()
    my_claims = db.execute(
        "SELECT claims.*, items.title FROM claims "
        "JOIN items ON claims.item_id = items.id "
        "WHERE claims.user_id = ? ORDER BY claims.id DESC",
        (session["user_id"],)
    ).fetchall()
    db.close()

    return render_template(
        "dashboard.html", items=my_items, claims=my_claims
    )


@app.route("/admin")
@admin_required
def admin():
    db = get_db()
    all_items = db.execute(
        "SELECT items.*, users.name AS owner FROM items "
        "JOIN users ON items.user_id = users.id ORDER BY items.id DESC"
    ).fetchall()
    claims = db.execute(
        "SELECT claims.*, items.title, users.name AS claimant "
        "FROM claims JOIN items ON claims.item_id = items.id "
        "JOIN users ON claims.user_id = users.id ORDER BY claims.id DESC"
    ).fetchall()
    db.close()
    return render_template("admin.html", items=all_items, claims=claims)


@app.route("/admin/item/<int:item_id>/<action>", methods=["POST"])
@admin_required
def manage_item(item_id, action):
    if action not in {"resolve", "reopen"}:
        abort(400)

    status = "resolved" if action == "resolve" else "open"
    db = get_db()
    db.execute("UPDATE items SET status = ? WHERE id = ?", (status, item_id))
    db.commit()
    db.close()
    flash("Item status updated.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/claim/<int:claim_id>/<action>", methods=["POST"])
@admin_required
def manage_claim(claim_id, action):
    if action not in {"approve", "reject"}:
        abort(400)

    status = "approved" if action == "approve" else "rejected"
    db = get_db()
    db.execute(
        "UPDATE claims SET status = ? WHERE id = ?", (status, claim_id)
    )
    db.commit()
    db.close()
    flash("Claim status updated.", "success")
    return redirect(url_for("admin"))


@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/contact", methods=["GET", "POST"])
def contact():
    if request.method == "POST":
        flash("Thank you for your message. This demo does not send messages.", "info")
        return redirect(url_for("contact"))
    return render_template("contact.html")


@app.errorhandler(403)
def forbidden(error):
    return render_template("error.html", message="Access denied."), 403


@app.errorhandler(404)
def not_found(error):
    return render_template("error.html", message="Page not found."), 404


if _name_ == "_main_":
    init_db()
    app.run(debug=True)
