"""Sayfa yönlendirmeleri (routes)."""
import re
from functools import wraps

from flask import (
    Blueprint,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from . import csrf, db
from .models import Comment, Movie, User
from .sanitizer import plain_text, sanitize_comment
from .security_headers import log_csp_report
from .seed import movie_meta

bp = Blueprint("main", __name__)

# GÜVENLİK: Kullanıcı adı beyaz liste (whitelist) ile doğrulanır.
# Sadece harf, rakam ve alt çizgi; HTML/JS karakterleri baştan reddedilir.
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")
MIN_PASSWORD_LEN = 8
MAX_COMMENT_LEN = 1000
MAX_SEARCH_LEN = 100


@bp.app_context_processor
def inject_helpers():
    return {"movie_meta": movie_meta}


@bp.before_app_request
def load_user():
    user_id = session.get("user_id")
    g.user = db.session.get(User, user_id) if user_id else None


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Bu işlem için giriş yapmalısınız.")
            return redirect(url_for("main.login"))
        return view(*args, **kwargs)

    return wrapped


@bp.route("/")
def index():
    movies = Movie.query.order_by(Movie.title).all()
    # Öne çıkan film: en çok yorum alan (eşitlikte alfabetik ilk).
    featured = max(movies, key=lambda m: len(m.comments), default=None)
    return render_template("index.html", movies=movies, featured=featured)


@bp.route("/film/<int:movie_id>")
def movie_detail(movie_id):
    movie = db.session.get(Movie, movie_id) or abort(404)
    return render_template(
        "movie_detail.html", movie=movie, max_len=MAX_COMMENT_LEN
    )


@bp.route("/film/<int:movie_id>/yorum", methods=["POST"])
@login_required
def add_comment(movie_id):
    movie = db.session.get(Movie, movie_id) or abort(404)
    body = request.form.get("body", "").strip()

    # GÜVENLİK: Sunucu tarafı doğrulama (istemci tarafına asla güvenilmez).
    # plain_text: sadece "<script>...</script>" gibi temizlenince boş kalan
    # yorumlar da reddedilir.
    if not body or not plain_text(body):
        flash("Yorum boş olamaz.")
    elif len(body) > MAX_COMMENT_LEN:
        flash(f"Yorum en fazla {MAX_COMMENT_LEN} karakter olabilir.")
    else:
        # GÜVENLİK: Temizlik KAYIT anında, sunucuda yapılır.
        # Böylece veritabanındaki gösterilecek HTML her zaman temizdir.
        db.session.add(
            Comment(
                body=body,
                body_html=sanitize_comment(body),
                user=g.user,
                movie=movie,
            )
        )
        db.session.commit()
        flash("Yorumunuz eklendi.")
    return redirect(url_for("main.movie_detail", movie_id=movie.id))


@bp.route("/ara")
def search():
    q = request.args.get("q", "").strip()[:MAX_SEARCH_LEN]
    results = []
    if q:
        # GÜVENLİK: SQLAlchemy parametreli sorgu kullanır (SQL injection yok).
        # autoescape=True: kullanıcının yazdığı % ve _ joker karakter sayılmaz.
        results = (
            Movie.query.filter(Movie.title.contains(q, autoescape=True))
            .order_by(Movie.title)
            .all()
        )
    # Not: q değeri sayfada geri gösterilir (yansıyan/reflected XSS için
    # klasik nokta). Jinja2 autoescape bunu güvenli hale getirir.
    return render_template("search.html", q=q, results=results)


@bp.route("/kayit", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        error = None
        if not USERNAME_RE.match(username):
            error = "Kullanıcı adı 3-30 karakter olmalı; sadece harf, rakam ve _ içerebilir."
        elif len(password) < MIN_PASSWORD_LEN:
            error = f"Şifre en az {MIN_PASSWORD_LEN} karakter olmalı."
        elif User.query.filter_by(username=username).first():
            error = "Bu kullanıcı adı alınmış."

        if error:
            flash(error)
        else:
            user = User(username=username)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            flash("Kayıt başarılı, giriş yapabilirsiniz.")
            return redirect(url_for("main.login"))

    return render_template("register.html")


@bp.route("/giris", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = User.query.filter_by(username=username).first()

        # GÜVENLİK: "Kullanıcı yok" ve "şifre yanlış" için aynı mesaj
        # (kullanıcı adı tahminini zorlaştırır).
        if user is None or not user.check_password(password):
            flash("Kullanıcı adı veya şifre hatalı.")
        else:
            # GÜVENLİK: Girişte oturum sıfırlanır (session fixation önlemi).
            session.clear()
            session["user_id"] = user.id
            flash(f"Hoş geldin, {user.username}!")
            return redirect(url_for("main.index"))

    return render_template("login.html")


@bp.route("/csp-rapor", methods=["POST"])
@csrf.exempt  # Raporu tarayıcı kendisi gönderir, CSRF token ekleyemez.
def csp_report():
    # Bu uç nokta hiçbir veri değiştirmez, sadece log yazar; CSRF muafiyeti
    # bu yüzden güvenlidir.
    log_csp_report()
    return "", 204


@bp.route("/cikis", methods=["POST"])
def logout():
    # Çıkış POST ile yapılır; CSRF koruması sayesinde başka bir site
    # kullanıcıyı zorla çıkış yaptıramaz.
    session.clear()
    flash("Çıkış yapıldı.")
    return redirect(url_for("main.index"))
