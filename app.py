import os, sqlite3
from flask import Flask, render_template_string, request, redirect, url_for, flash
from flask_login import (LoginManager, UserMixin, login_user, logout_user,
                         login_required, current_user)
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-this-secret"
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB

UPLOAD_FOLDER = os.path.join(app.root_path, "static", "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
ALLOWED_EXT = {"jpg", "jpeg", "png"}
ALLOWED_MIME = {"image/jpeg", "image/png"}
DB = "profiles.db"

def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

with get_db() as c:
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        display_name TEXT,
        image_filename TEXT)""")

login_manager = LoginManager(app)
login_manager.login_view = "login"

class User(UserMixin):
    def __init__(self, row):
        self.id = row["id"]
        self.username = row["username"]
        self.display_name = row["display_name"] or row["username"]
        self.image_filename = row["image_filename"]

@login_manager.user_loader
def load_user(user_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return User(row) if row else None

LAYOUT = """
<!doctype html><title>Profile App</title>
<body style="font-family:sans-serif;max-width:480px;margin:40px auto">
{% with msgs = get_flashed_messages() %}{% for m in msgs %}
<p style="background:#dff0d8;padding:8px">{{ m }}</p>{% endfor %}{% endwith %}
{{ body|safe }}
</body>
"""

def page(body_template, **ctx):
    body = render_template_string(body_template, **ctx)
    return render_template_string(LAYOUT, body=body)

def allowed(file):
    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    return ext in ALLOWED_EXT and file.mimetype in ALLOWED_MIME

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u, p = request.form["username"].strip(), request.form["password"]
        try:
            with get_db() as c:
                c.execute("INSERT INTO users (username, password_hash, display_name) VALUES (?, ?, ?)",
                          (u, generate_password_hash(p), u))
            flash("Registered! Please log in.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username already taken.")
    return page("""<h2>Register</h2><form method="post">
        <input name="username" placeholder="Username" required><br><br>
        <input name="password" type="password" placeholder="Password" required><br><br>
        <button>Register</button></form><a href="{{ url_for('login') }}">Login</a>""")

@app.route("/", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        conn = get_db()
        row = conn.execute("SELECT * FROM users WHERE username = ?",
                           (request.form["username"].strip(),)).fetchone()
        conn.close()
        if row and check_password_hash(row["password_hash"], request.form["password"]):
            login_user(User(row))
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.")
    return page("""<h2>Login</h2><form method="post">
        <input name="username" placeholder="Username" required><br><br>
        <input name="password" type="password" placeholder="Password" required><br><br>
        <button>Login</button></form><a href="{{ url_for('register') }}">Register</a>""")

@app.route("/dashboard")
@login_required
def dashboard():
    return page("""<h2>Dashboard</h2>
        {% if user.image_filename %}
        <img src="{{ url_for('static', filename='uploads/' + user.image_filename) }}"
             width="150" style="border-radius:50%">
        {% else %}<p><em>No profile picture yet.</em></p>{% endif %}
        <h3>{{ user.display_name }}</h3>
        <a href="{{ url_for('profile') }}">Edit profile</a> |
        <a href="{{ url_for('logout') }}">Logout</a>""", user=current_user)

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        name = request.form.get("display_name", "").strip()
        file = request.files.get("image")
        filename = current_user.image_filename

        if file and file.filename:
            if not allowed(file):
                flash("Only .jpg, .jpeg, and .png images are allowed.")
                return redirect(url_for("profile"))
            filename = f"{current_user.id}_{secure_filename(file.filename)}"
            file.save(os.path.join(UPLOAD_FOLDER, filename))

        # Only the logged-in user's own row can be updated
        with get_db() as c:
            c.execute("UPDATE users SET display_name = ?, image_filename = ? WHERE id = ?",
                      (name or current_user.username, filename, current_user.id))
        flash("Profile updated successfully!")
        return redirect(url_for("dashboard"))

    return page("""<h2>Edit Profile</h2>
        <form method="post" enctype="multipart/form-data">
        <input name="display_name" value="{{ user.display_name }}" required><br><br>
        <input type="file" name="image" accept=".jpg,.jpeg,.png"><br><br>
        <button>Save</button></form><a href="{{ url_for('dashboard') }}">Back</a>""",
        user=current_user)

@app.route("/logout")
def logout():
    logout_user()
    return redirect(url_for("login"))

if __name__ == "__main__":
    app.run(debug=True)
