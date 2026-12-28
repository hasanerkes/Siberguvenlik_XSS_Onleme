"""Sayfa yönlendirmeleri (routes)."""
from datetime import timedelta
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
from .sanitizer import sanitize_comment
from .security_headers import log_csp_report
from .seed import movie_meta
from .sessions import (
    SESSION_KEY,
    active_session_count,
    current_user,
    end_all_sessions,
    end_session,
    start_session,
)
from .validators import MAX_COMMENT_LEN, check_comment, clean_search, valid_username

bp = Blueprint("main", __name__)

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


# Türkiye saati yıl boyunca UTC+3'tür. (zoneinfo, Windows'ta ek paket ister.)
TURKEY_OFFSET = timedelta(hours=3)


@bp.app_template_filter("tarih")
def format_date(utc_time):
    """Veritabanındaki UTC zamanı Türkiye saatiyle gösterir."""
    return (utc_time + TURKEY_OFFSET).strftime("%d.%m.%Y %H:%M")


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
    g.user = current_user()
    if g.user is None and SESSION_KEY in session:
        # Süresi dolmuş, iptal edilmiş veya kullanıcısı silinmiş oturum: temizle.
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

    # GÜVENLİK: Sunucu tarafı doğrulama (istemci tarafına asla güvenilmez).
    body, error = check_comment(request.form.get("body", ""))
    if error:
        flash(error)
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
    q = clean_search(request.args.get("q", ""))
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

        if not valid_username(username):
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
        password = request.form.get("password", "")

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
        if user is not None and len(password) <= MAX_PASSWORD_LEN:
            ok = user.check_password(password)
        else:
            # Sabit süre için sahte doğrulama (aşırı uzun şifre kırpılarak).
            check_password_hash(_DUMMY_HASH, password[:MAX_PASSWORD_LEN])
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
            # GÜVENLİK: Girişte yeni bir oturum anahtarı üretilir (session
            # fixation önlemi) ve sunucuda kaydedilir (bkz. app/sessions.py).
            start_session(user)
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
    # kullanıcıyı zorla çıkış yaptıramaz. Oturum sunucuda da iptal edilir;
    # çerezin önceden alınmış bir kopyası artık çalışmaz.
    end_session()
    flash("Çıkış yapıldı.")
    return redirect(url_for("main.index"))


@bp.route("/cikis/hepsi", methods=["POST"])
@login_required
def logout_all():
    end_all_sessions(g.user)
    flash("Tüm cihazlardaki oturumlarınız kapatıldı.")
    return redirect(url_for("main.login"))


@bp.route("/hesap")
@login_required
def account():
    return render_template(
        "account.html",
        session_count=active_session_count(g.user),
        session_hours=current_app.permanent_session_lifetime.seconds // 3600,
    )


@bp.route("/hesap/sifre", methods=["POST"])
@login_required
def change_password():
    current = request.form.get("current", "")
    new = request.form.get("new", "")
    user_key = f"giris-kullanici:{g.user.username.lower()}"

    # GÜVENLİK: Mevcut şifre sorulur; açık bir oturumu ele geçiren kişi hesabı
    # kalıcı olarak alamaz. Denemeler giriş kilidiyle aynı sayaca işler.
    if limiter().is_blocked(user_key, *LOGIN_FAIL_PER_USER):
        flash("Çok fazla deneme yapıldı. Lütfen daha sonra tekrar deneyin.")
    elif len(current) > MAX_PASSWORD_LEN or not g.user.check_password(current):
        limiter().hit(user_key, *LOGIN_FAIL_PER_USER)
        flash("Mevcut şifre hatalı.")
    elif error := check_password(new, g.user.username):
        flash(error)
    else:
        user = g.user
        user.set_password(new)
        # Bütün oturumlar iptal edilir, bu tarayıcıya yeni bir oturum açılır.
        end_all_sessions(user)
        start_session(user)
        flash("Şifreniz değiştirildi. Diğer cihazlardaki oturumlar kapatıldı.")
    return redirect(url_for("main.account"))
