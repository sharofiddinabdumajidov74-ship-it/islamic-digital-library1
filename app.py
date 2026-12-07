import os
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, session, send_from_directory, abort, Response
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from models import db, User, Book, Category, Bookmark

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
BOOK_FOLDER = os.path.join(UPLOAD_FOLDER, "books")
COVER_FOLDER = os.path.join(UPLOAD_FOLDER, "covers")
ALLOWED_BOOKS = {"pdf"}
ALLOWED_IMAGES = {"png", "jpg", "jpeg", "webp"}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or "local-development-only-change-before-deployment"
database_url = os.environ.get("DATABASE_URL", "sqlite:///" + os.path.join(BASE_DIR, "library.db"))
if database_url.startswith("postgres://"):
    database_url = database_url.replace("postgres://", "postgresql+psycopg://", 1)
elif database_url.startswith("postgresql://"):
    database_url = database_url.replace("postgresql://", "postgresql+psycopg://", 1)
app.config["SQLALCHEMY_DATABASE_URI"] = database_url
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("FLASK_ENV") == "production"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["MAX_CONTENT_LENGTH"] = 30 * 1024 * 1024
app.config["BOOK_FOLDER"] = BOOK_FOLDER
app.config["COVER_FOLDER"] = COVER_FOLDER

os.makedirs(BOOK_FOLDER, exist_ok=True)
os.makedirs(COVER_FOLDER, exist_ok=True)
db.init_app(app)
csrf = CSRFProtect(app)

def allowed_file(filename, extensions):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in extensions

def current_user():
    uid = session.get("user_id")
    return db.session.get(User, uid) if uid else None

@app.context_processor
def inject_globals():
    return {"current_user": current_user(), "now_year": datetime.now().year}

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            flash("Bu sahifaga kirish uchun tizimga kiring.", "warning")
            return redirect(url_for("login"))
        if not user.is_active:
            session.clear()
            flash("Hisobingiz hali administrator tomonidan tasdiqlanmagan.", "warning")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        if not current_user().is_admin:
            abort(403)
        return fn(*args, **kwargs)
    return wrapper

@app.route("/robots.txt")
def robots_txt():
    lines = [
        "User-agent: *",
        "Allow: /",
        "Disallow: /admin",
        "Disallow: /login",
        "Disallow: /register",
        "Disallow: /saved",
        "Sitemap: https://islamic-digital-library1.onrender.com/sitemap.xml"
    ]
    return Response("\\n".join(lines), mimetype="text/plain")

@app.route("/sitemap.xml")
def sitemap():
    xml = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://islamic-digital-library1.onrender.com/</loc>
    <changefreq>weekly</changefreq>
    <priority>1.0</priority>
  </url>
</urlset>"""
    return Response(xml, mimetype="application/xml")

@app.route("/")
def index():
    query = request.args.get("q", "").strip()
    category_id = request.args.get("category", type=int)
    books_query = Book.query.filter_by(is_published=True)
    if query:
        like = f"%{query}%"
        books_query = books_query.filter(
            db.or_(Book.title.ilike(like), Book.author.ilike(like), Book.description.ilike(like))
        )
    if category_id:
        books_query = books_query.filter_by(category_id=category_id)
    books = books_query.order_by(Book.created_at.desc()).all()
    categories = Category.query.order_by(Category.name).all()
    return render_template("index.html", books=books, categories=categories,
                           selected_category=category_id, search_query=query)

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        student_id = request.form.get("student_id", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not all([full_name, student_id, email, password]):
            flash("Barcha maydonlarni to‘ldiring.", "danger")
        elif len(password) < 8:
            flash("Parol kamida 8 ta belgidan iborat bo‘lsin.", "danger")
        elif User.query.filter(db.or_(User.email == email, User.student_id == student_id)).first():
            flash("Bu email yoki talaba ID avval ro‘yxatdan o‘tgan.", "danger")
        else:
            user = User(full_name=full_name, student_id=student_id, email=email,
                        password_hash=generate_password_hash(password), is_active=False)
            db.session.add(user)
            db.session.commit()
            flash("Ro‘yxatdan o‘tish so‘rovingiz yuborildi. Administrator tasdiqlagach kira olasiz.", "success")
            return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        login_value = request.form.get("login", "").strip()
        password = request.form.get("password", "")
        user = User.query.filter(
            db.or_(
                User.email == login_value.lower(),
                User.student_id == login_value
            )
        ).first()
        if user and check_password_hash(user.password_hash, password):
            if not user.is_active:
                flash("Hisobingiz hali tasdiqlanmagan. Administratorga murojaat qiling.", "warning")
                return render_template("login.html")
            session.clear()
            session["user_id"] = user.id
            flash("Xush kelibsiz!", "success")
            return redirect(url_for("index"))
        flash("Email/ID yoki parol noto‘g‘ri.", "danger")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("Tizimdan chiqdingiz.", "info")
    return redirect(url_for("index"))

@app.route("/book/<int:book_id>")
@login_required
def book_detail(book_id):
    book = Book.query.filter_by(id=book_id, is_published=True).first_or_404()
    saved = Bookmark.query.filter_by(user_id=current_user().id, book_id=book.id).first() is not None
    return render_template("book_detail.html", book=book, saved=saved)

@app.route("/book/<int:book_id>/download")
@login_required
def download_book(book_id):
    book = Book.query.filter_by(id=book_id, is_published=True).first_or_404()
    return send_from_directory(BOOK_FOLDER, book.file_name, as_attachment=True, download_name=book.file_name)

@app.route("/bookmark/<int:book_id>", methods=["POST"])
@login_required
def toggle_bookmark(book_id):
    book = Book.query.filter_by(id=book_id, is_published=True).first_or_404()
    mark = Bookmark.query.filter_by(user_id=current_user().id, book_id=book.id).first()
    if mark:
        db.session.delete(mark)
        flash("Kitob saqlanganlar ro‘yxatidan olindi.", "info")
    else:
        db.session.add(Bookmark(user_id=current_user().id, book_id=book.id))
        flash("Kitob saqlandi.", "success")
    db.session.commit()
    return redirect(url_for("book_detail", book_id=book.id))

@app.route("/saved")
@login_required
def saved_books():
    marks = Bookmark.query.filter_by(user_id=current_user().id).order_by(Bookmark.created_at.desc()).all()
    return render_template("saved.html", marks=marks)

@app.route("/admin")
@admin_required
def admin_dashboard():
    return render_template("admin/dashboard.html",
        pending_users=User.query.filter_by(is_active=False, is_admin=False).order_by(User.created_at.desc()).all(),
        books=Book.query.order_by(Book.created_at.desc()).all(),
        users_count=User.query.filter_by(is_admin=False).count(),
        books_count=Book.query.count())

@app.route("/admin/user/<int:user_id>/approve", methods=["POST"])
@admin_required
def approve_user(user_id):
    user = User.query.get_or_404(user_id)
    user.is_active = True
    db.session.commit()
    flash(f"{user.full_name} hisobi tasdiqlandi.", "success")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/user/<int:user_id>/delete", methods=["POST"])
@admin_required
def delete_user(user_id):
    user = User.query.get_or_404(user_id)
    if user.is_admin:
        abort(400)
    db.session.delete(user)
    db.session.commit()
    flash("Foydalanuvchi so‘rovi o‘chirildi.", "info")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/book/new", methods=["GET", "POST"])
@admin_required
def new_book():
    categories = Category.query.order_by(Category.name).all()
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        author = request.form.get("author", "").strip()
        description = request.form.get("description", "").strip()
        category_id = request.form.get("category_id", type=int)
        pdf = request.files.get("pdf")
        cover = request.files.get("cover")
        if not title or not pdf or not pdf.filename or not allowed_file(pdf.filename, ALLOWED_BOOKS):
            flash("Kitob nomi va PDF fayl majburiy.", "danger")
        elif not Category.query.get(category_id):
            flash("Kategoriyani tanlang.", "danger")
        else:
            safe_pdf = secure_filename(pdf.filename)
            filename = f"{datetime.utcnow().strftime('%Y%m%d%H%M%S%f')}_{safe_pdf}"
            pdf.save(os.path.join(BOOK_FOLDER, filename))
            cover_name = None
            if cover and cover.filename and allowed_file(cover.filename, ALLOWED_IMAGES):
                safe_cover = secure_filename(cover.filename)
                cover_name = f"{datetime.utcnow().strftime('%Y%m%d%H%M%S%f')}_{safe_cover}"
                cover.save(os.path.join(COVER_FOLDER, cover_name))
            book = Book(title=title, author=author or "Noma’lum", description=description,
                        category_id=category_id, file_name=filename, cover_name=cover_name,
                        is_published=True)
            db.session.add(book)
            db.session.commit()
            flash("Kitob kutubxonaga qo‘shildi.", "success")
            return redirect(url_for("admin_dashboard"))
    return render_template("admin/book_form.html", categories=categories)

@app.route("/admin/book/<int:book_id>/delete", methods=["POST"])
@admin_required
def delete_book(book_id):
    book = Book.query.get_or_404(book_id)
    for folder, filename in [(BOOK_FOLDER, book.file_name), (COVER_FOLDER, book.cover_name)]:
        if filename:
            path = os.path.join(folder, filename)
            if os.path.isfile(path):
                os.remove(path)
    db.session.delete(book)
    db.session.commit()
    flash("Kitob o‘chirildi.", "info")
    return redirect(url_for("admin_dashboard"))

@app.route("/uploads/covers/<path:filename>")
def cover_file(filename):
    return send_from_directory(COVER_FOLDER, filename)

@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, message="Bu sahifaga kirish huquqingiz yo‘q."), 403

@app.errorhandler(404)
def not_found(_):
    return render_template("error.html", code=404, message="Sahifa topilmadi."), 404

def initialize():
    with app.app_context():
        db.create_all()
        if Category.query.count() == 0:
            for name in ["Adabiyot", "Tarix", "Geografiya", "Biologiya", "Fizika", "Matematika", "Informatika", "Iqtisodiyot", "Huquq", "Chet tillari", "Boshqa"]:
                db.session.add(Category(name=name))
            db.session.commit()
        admin_email = os.environ.get("ADMIN_EMAIL", "admin@library.local")
        admin_password = os.environ.get("ADMIN_PASSWORD", "ChangeMe123!")
        if os.environ.get("FLASK_ENV") == "production" and (
            not os.environ.get("SECRET_KEY") or not os.environ.get("ADMIN_EMAIL")
            or not os.environ.get("ADMIN_PASSWORD")
        ):
            raise RuntimeError("Production uchun SECRET_KEY, ADMIN_EMAIL va ADMIN_PASSWORD sozlanishi shart.")
        admin = User.query.filter_by(email=admin_email).first()

        if admin:
            if not admin.is_admin:
                raise RuntimeError(
                    "ADMIN_EMAIL oddiy foydalanuvchiga tegishli. "
                    "Render Environment'da boshqa admin email kiriting."
                )
            admin.password_hash = generate_password_hash(admin_password)
            admin.is_active = True
        else:
            admin = User(
                full_name="Kutubxona administratori",
                student_id="ADMIN-001",
                email=admin_email,
                password_hash=generate_password_hash(admin_password),
                is_active=True,
                is_admin=True
            )
            db.session.add(admin)

        db.session.commit()

initialize()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=os.environ.get("FLASK_ENV") != "production")
