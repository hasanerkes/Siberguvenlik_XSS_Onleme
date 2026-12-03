"""Sayfa yönlendirmeleri (routes)."""
import re
from functools import wraps

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from sqlalchemy import func
from werkzeug.security import check_password_hash, generate_password_hash

from . import csrf, db
from .models import Comment, Movie, User
from .password_policy import MAX_PASSWORD_LEN, MIN_PASSWORD_LEN, check_password
from .sanitizer import plain_text, sanitize_comment
from .security_headers import log_csp_report
from .seed import movie_meta

bp = Blueprint("main", __name__)

# GÜVENLİK: Kullanıcı adı beyaz liste (whitelist) ile doğrulanır.
# Sadece harf, rakam ve alt çizgi; HTML/JS karakterleri baştan reddedilir.
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")
MAX_COMMENT_LEN = 1000
MAX_SEARCH_LEN = 100

# GÜVENLİK: İstek sınırları -> (izin verilen sayı, pencere saniye)
LOGIN_FAIL_PER_IP = (20, 15 * 60)    # Bir IP'den 15 dk'da en fazla 20 hatalı giriş
LOGIN_FAIL_PER_USER = (5, 15 * 60)   # Bir hesaba 15 dk'da en fazla 5 hatalı giriş
REGISTER_PER_IP = (5, 60 * 60)       # Bir IP'den saatte en fazla 5 kayıt
COMMENT_PER_USER = (5, 60)           # Kullanıcı başına dakikada en fazla 5 yorum
CSP_REPORT_PER_IP = (30, 60)         # Rapor ucu: IP başına dakikada 30 rapor

# GÜVENLİK: Kullanıcı bulunamadığında da bir hash doğrulaması yapılır.
# Aksi halde "kullanıcı yok" yanıtı (hash hesaplanmadığı için) belirgin
# şekilde daha hızlı döner ve saldırgan yanıt süresine bakarak hangi
# kullanıcı adlarının kayıtlı olduğunu öğrenebilir (timing attack).
_DUMMY_HASH = generate_password_hash("zamanlama-saldirisina-karsi-sahte-sifre")


def limiter():
    return current_app.extensions["rate_limiter"]


def too_many(template, key, window, **ctx):
    minutes = max(1, -(-limiter().retry_after(key, window) // 60))
    flash(f"Çok fazla deneme yapıldı. Lütfen {minutes} dakika sonra tekrar deneyin.")
    resp = current_app.make_response((render_template(template, **ctx), 429))
    resp.headers["Retry-After"] = str(limiter().retry_after(key, window))
    return resp


@bp.app_context_processor
def inject_helpers():
    return {
        "movie_meta": movie_meta,
        "min_password_len": MIN_PASSWORD_LEN,
        "max_password_len": MAX_PASSWORD_LEN,
    }


@bp.before_app_request
def load_user():
    user_id = session.get("user_id")
    g.user = db.session.get(User, user_id) if user_id else None
    if user_id and g.user is None:
        # Silinmiş bir kullanıcıya ait eski oturum: temizle.
        session.clear()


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
    elif not limiter().hit(f"yorum:{g.user.id}", *COMMENT_PER_USER):
        # GÜVENLİK: Spam / otomatik payload yağmuruna karşı sınır.
        flash("Çok hızlı yorum gönderiyorsunuz. Lütfen biraz bekleyin.")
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
        ip_key = f"kayit-ip:{request.remote_addr}"
        if limiter().is_blocked(ip_key, *REGISTER_PER_IP):
            return too_many("register.html", ip_key, REGISTER_PER_IP[1])

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not USERNAME_RE.match(username):
            error = "Kullanıcı adı 3-30 karakter olmalı; sadece harf, rakam ve _ içerebilir."
        else:
            error = check_password(password, username)
        # GÜVENLİK: Büyük/küçük harf duyarsız benzersizlik. "ali" varken
        # "Ali" kaydedilemez; aksi halde başkasını taklit eden (impersonation)
        # hesaplar açılabilirdi.
        if not error and User.query.filter(func.lower(User.username) == username.lower()).first():
            error = "Bu kullanıcı adı alınmış."

        if error:
            flash(error)
        else:
            limiter().hit(ip_key, *REGISTER_PER_IP)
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
        username = request.form.get("username", "").strip()[:30]
        password = request.form.get("password", "")[:MAX_PASSWORD_LEN]

        # GÜVENLİK: Kaba kuvvet koruması iki anahtarla yapılır:
        #  - IP bazlı: tek bir makineden çok sayıda hesaba deneme
        #  - Hesap bazlı: dağıtık (farklı IP'lerden) tek hesaba deneme
        # Kilit, kullanıcı var olsun ya da olmasın aynı şekilde uygulanır;
        # böylece kilit mesajından hesabın varlığı anlaşılamaz.
        ip_key = f"giris-ip:{request.remote_addr}"
        user_key = f"giris-kullanici:{username.lower()}"
        for key, (limit, window) in ((ip_key, LOGIN_FAIL_PER_IP), (user_key, LOGIN_FAIL_PER_USER)):
            if limiter().is_blocked(key, limit, window):
                current_app.logger.warning(
                    "Giriş engellendi (rate limit): kullanici=%r ip=%r", username, request.remote_addr
                )
                return too_many("login.html", key, window)

        user = User.query.filter(func.lower(User.username) == username.lower()).first()
        if user is not None:
            ok = user.check_password(password)
        else:
            check_password_hash(_DUMMY_HASH, password)  # sabit süre için
            ok = False

        # GÜVENLİK: "Kullanıcı yok" ve "şifre yanlış" için aynı mesaj
        # (kullanıcı adı tahminini zorlaştırır).
        if not ok:
            limiter().hit(ip_key, *LOGIN_FAIL_PER_IP)
            limiter().hit(user_key, *LOGIN_FAIL_PER_USER)
            # %r: kullanıcı adındaki satır sonları log'a sahte satır ekleyemez.
            current_app.logger.warning(
                "Hatalı giriş denemesi: kullanici=%r ip=%r", username, request.remote_addr
            )
            flash("Kullanıcı adı veya şifre hatalı.")
        else:
            limiter().reset(user_key)
            # GÜVENLİK: Girişte oturum sıfırlanır (session fixation önlemi).
            session.clear()
            session["user_id"] = user.id
            # Oturum, PERMANENT_SESSION_LIFETIME süresi sonunda düşer.
            session.permanent = True
            flash(f"Hoş geldin, {user.username}!")
            return redirect(url_for("main.index"))

    return render_template("login.html")


@bp.route("/csp-rapor", methods=["POST"])
@csrf.exempt  # Raporu tarayıcı kendisi gönderir, CSRF token ekleyemez.
def csp_report():
    # Bu uç nokta hiçbir veri değiştirmez, sadece log yazar; CSRF muafiyeti
    # bu yüzden güvenlidir. İstek sınırı, log dosyasının şişirilmesini engeller.
    if limiter().hit(f"csp-ip:{request.remote_addr}", *CSP_REPORT_PER_IP):
        log_csp_report()
    return "", 204


@bp.route("/cikis", methods=["POST"])
def logout():
    # Çıkış POST ile yapılır; CSRF koruması sayesinde başka bir site
    # kullanıcıyı zorla çıkış yaptıramaz.
    session.clear()
    flash("Çıkış yapıldı.")
    return redirect(url_for("main.index"))
