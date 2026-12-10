import os
import uuid
import sqlite3
from datetime import datetime
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, send_from_directory, abort, g
)
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "bbs.db")
STORAGE_DIR = os.path.join(BASE_DIR, "storage", "users")
MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50 MB upload cap

os.makedirs(STORAGE_DIR, exist_ok=True)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("BBS_SECRET", "change-me-in-production")
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH

login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to access the board."

# ---------- Database helpers ----------

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            parent_id INTEGER,
            title TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (parent_id) REFERENCES posts(id)
        );
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            filename TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            size INTEGER NOT NULL,
            uploaded_at TEXT NOT NULL,
            FOREIGN KEY (owner_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS transfers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_id INTEGER NOT NULL,
            from_user_id INTEGER NOT NULL,
            to_user_id INTEGER NOT NULL,
            sent_at TEXT NOT NULL,
            FOREIGN KEY (file_id) REFERENCES files(id),
            FOREIGN KEY (from_user_id) REFERENCES users(id),
            FOREIGN KEY (to_user_id) REFERENCES users(id)
        );
        """
    )
    db.commit()
    db.close()

# ---------- User model / loader ----------

class User(UserMixin):
    def __init__(self, row):
        self.id = row["id"]
        self.username = row["username"]
        self.password_hash = row["password_hash"]

    @staticmethod
    def by_id(user_id):
        db = get_db()
        row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return User(row) if row else None

    @staticmethod
    def by_name(username):
        db = get_db()
        row = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        return User(row) if row else None

@login_manager.user_loader
def load_user(user_id):
    return User.by_id(int(user_id))

# ---------- Helpers ----------

def user_folder(user_id):
    path = os.path.join(STORAGE_DIR, str(user_id))
    os.makedirs(path, exist_ok=True)
    return path

def now():
    return datetime.utcnow().isoformat(timespec="seconds")

# ---------- Routes: auth ----------

@app.route("/")
def index():
    return redirect(url_for("board"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        if not username or not password:
            flash("Username and password are required.")
            return redirect(url_for("register"))
        if User.by_name(username):
            flash("That username is already taken.")
            return redirect(url_for("register"))
        db = get_db()
        db.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?,?,?)",
            (username, generate_password_hash(password), now()),
        )
        db.commit()
        row = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        user_folder(row["id"])
        flash("Account created. Please log in.")
        return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        user = User.by_name(username)
        if user and check_password_hash(user.password_hash, password):
            login_user(user)
            user_folder(user.id)
            return redirect(url_for("board"))
        flash("Invalid credentials.")
    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))

# ---------- Routes: posts ----------

@app.route("/board")
@login_required
def board():
    db = get_db()
    posts = db.execute(
        """
        SELECT p.*, u.username
        FROM posts p JOIN users u ON u.id = p.user_id
        WHERE p.parent_id IS NULL
        ORDER BY p.created_at DESC
        """
    ).fetchall()
    return render_template("board.html", posts=posts)

@app.route("/post/new", methods=["GET", "POST"])
@login_required
def new_post():
    if request.method == "POST":
        title = (request.form.get("title") or "").strip()
        body = (request.form.get("body") or "").strip()
        if not title or not body:
            flash("Title and body are required.")
            return redirect(url_for("new_post"))
        db = get_db()
        db.execute(
            "INSERT INTO posts (user_id, parent_id, title, body, created_at) VALUES (?,?,?,?,?)",
            (current_user.id, None, title, body, now()),
        )
        db.commit()
        return redirect(url_for("board"))
    return render_template("new_post.html")

@app.route("/post/<int:post_id>", methods=["GET", "POST"])
@login_required
def view_post(post_id):
    db = get_db()
    post = db.execute(
        "SELECT p.*, u.username FROM posts p JOIN users u ON u.id = p.user_id WHERE p.id = ?",
        (post_id,),
    ).fetchone()
    if not post:
        abort(404)
    if request.method == "POST":
        body = (request.form.get("body") or "").strip()
        if body:
            db.execute(
                "INSERT INTO posts (user_id, parent_id, title, body, created_at) VALUES (?,?,?,?,?)",
                (current_user.id, post_id, f"Re: {post['title']}", body, now()),
            )
            db.commit()
        return redirect(url_for("view_post", post_id=post_id))
    replies = db.execute(
        "SELECT p.*, u.username FROM posts p JOIN users u ON u.id = p.user_id "
        "WHERE p.parent_id = ? ORDER BY p.created_at ASC",
        (post_id,),
    ).fetchall()
    return render_template("view_post.html", post=post, replies=replies)

# ---------- Routes: files ----------

@app.route("/files")
@login_required
def files():
    db = get_db()
    my_files = db.execute(
        "SELECT * FROM files WHERE owner_id = ? ORDER BY uploaded_at DESC",
        (current_user.id,),
    ).fetchall()
    inbox = db.execute(
        """
        SELECT t.*, f.filename, f.size, u.username AS from_username
        FROM transfers t
        JOIN files f ON f.id = t.file_id
        JOIN users u ON u.id = t.from_user_id
        WHERE t.to_user_id = ?
        ORDER BY t.sent_at DESC
        """,
        (current_user.id,),
    ).fetchall()
    return render_template("files.html", my_files=my_files, inbox=inbox)

@app.route("/files/upload", methods=["POST"])
@login_required
def upload_file():
    f = request.files.get("file")
    if not f or f.filename == "":
        flash("No file selected.")
        return redirect(url_for("files"))
    safe = secure_filename(f.filename)
    stored = f"{uuid.uuid4().hex}_{safe}"
    folder = user_folder(current_user.id)
    dest = os.path.join(folder, stored)
    f.save(dest)
    size = os.path.getsize(dest)
    db = get_db()
    db.execute(
        "INSERT INTO files (owner_id, filename, stored_name, size, uploaded_at) VALUES (?,?,?,?,?)",
        (current_user.id, safe, stored, size, now()),
    )
    db.commit()
    flash(f"Uploaded {safe}.")
    return redirect(url_for("files"))

@app.route("/files/download/<int:file_id>")
@login_required
def download_file(file_id):
    db = get_db()
    row = db.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    if not row:
        abort(404)
    if row["owner_id"] != current_user.id:
        abort(403)
    return send_from_directory(
        user_folder(row["owner_id"]), row["stored_name"], as_attachment=True,
        download_name=row["filename"],
    )

@app.route("/files/transfer/<int:file_id>", methods=["GET", "POST"])
@login_required
def transfer_file(file_id):
    db = get_db()
    row = db.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    if not row:
        abort(404)
    if row["owner_id"] != current_user.id:
        abort(403)
    if request.method == "POST":
        target_name = (request.form.get("to_user") or "").strip()
        target = User.by_name(target_name)
        if not target:
            flash("No such user.")
            return redirect(url_for("transfer_file", file_id=file_id))
        if target.id == current_user.id:
            flash("You cannot send a file to yourself.")
            return redirect(url_for("transfer_file", file_id=file_id))
        # Copy the file into recipient's folder
        import shutil
        src = os.path.join(user_folder(current_user.id), row["stored_name"])
        new_stored = f"{uuid.uuid4().hex}_{row['filename']}"
        dst = os.path.join(user_folder(target.id), new_stored)
        shutil.copy2(src, dst)
        cur = db.execute(
            "INSERT INTO files (owner_id, filename, stored_name, size, uploaded_at) VALUES (?,?,?,?,?)",
            (target.id, row["filename"], new_stored, row["size"], now()),
        )
        new_file_id = cur.lastrowid
        db.execute(
            "INSERT INTO transfers (file_id, from_user_id, to_user_id, sent_at) VALUES (?,?,?,?)",
            (new_file_id, current_user.id, target.id, now()),
        )
        db.commit()
        flash(f"Sent {row['filename']} to {target.username}.")
        return redirect(url_for("files"))
    return render_template("transfer.html", file=row)

# ---------- Bootstrap ----------

# ---------- Bootstrap ----------

if __name__ == "__main__":
    init_db()          # <-- always run; the SQL uses CREATE TABLE IF NOT EXISTS
    port = int(os.environ.get("BBS_PORT", 5000))
    host = os.environ.get("BBS_HOST", "127.0.0.1")
    app.run(debug=True, host=host, port=port)
