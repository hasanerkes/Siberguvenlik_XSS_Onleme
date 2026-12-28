"""Uygulama fabrikasi (application factory)."""
import os
import secrets
from datetime import timedelta

from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect

db = SQLAlchemy()
# GUVENLIK: Tum POST formlarinda CSRF token zorunlu.
# XSS ile birlikte sik kullanilan CSRF saldirilarini engeller.
csrf = CSRFProtect()


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, exist_ok=True)

    app.config.from_mapping(
        # GUVENLIK: SECRET_KEY kodda sabit degil. Ortam degiskeninden okunur,
        # yoksa her baslatmada rastgele uretilir (gelistirme icin).
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        SQLALCHEMY_DATABASE_URI="sqlite:///"
        + os.path.join(app.instance_path, "filmler.db"),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        # GUVENLIK: Oturum cerezi JavaScript ile okunamaz (HttpOnly).
        # Basarili bir XSS olsa bile cerez calinamaz.
        SESSION_COOKIE_HTTPONLY=True,
        # GUVENLIK: Cerez baska sitelerden gelen POST isteklerinde gonderilmez.
        SESSION_COOKIE_SAMESITE="Lax",
        # GUVENLIK: Oturum suresi siniri. Bitis zamani giriste veritabanina
        # yazilir ve uzatilmaz (app/sessions.py); calinan bir oturum da
        # giristen en fazla 2 saat sonra gecersiz olur.
        PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
        # Cerez her istekte yenilenmez (sure kaymaz).
        SESSION_REFRESH_EACH_REQUEST=False,
        # GUVENLIK: HTTPS ile yayindayken SESSION_COOKIE_SECURE=1 verilmeli;
        # cerez sifresiz HTTP uzerinden hic gonderilmez. Yerelde HTTP
        # kullanildigi icin varsayilan kapali.
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE") == "1",
        # Istek govdesi siniri (asiri buyuk yorumlara karsi): 64 KB
        MAX_CONTENT_LENGTH=64 * 1024,
        # DEMO MODU: Sunum icin kasitli zafiyetli sayfalar. Varsayilan KAPALI;
        # sadece XSS_DEMO=1 ortam degiskeniyle acilir (bkz. app/demo.py).
        DEMO_MODE=os.environ.get("XSS_DEMO") == "1",
    )
    if test_config:
        app.config.update(test_config)

    db.init_app(app)
    csrf.init_app(app)

    from . import routes
    from .errors import init_error_pages
    from .rate_limit import init_rate_limiter
    from .security_headers import init_security_headers

    app.register_blueprint(routes.bp)
    # GUVENLIK: Her yanita CSP ve diger guvenlik basliklari eklenir.
    init_security_headers(app)
    init_rate_limiter(app)
    init_error_pages(app)

    # GUVENLIK: Demo sayfalari bayrak kapaliyken HIC kaydedilmez;
    # yani bu adresler uygulamada var olmaz (404).
    if app.config["DEMO_MODE"]:
        from . import demo

        app.register_blueprint(demo.bp)
        app.logger.warning(
            "XSS DEMO MODU ACIK: /demo altinda kasitli zafiyetli sayfalar var. "
            "Sadece yerel sunum icin kullanin."
        )

    from .seed import seed_movies

    with app.app_context():
        db.create_all()
        seed_movies()

    return app
