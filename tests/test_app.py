"""Aşama 1: temel işlevler ve varsayılan güvenlik davranışları."""
from app import create_app, db
from app.models import Comment, Movie, User

from .conftest import login, register


# --- Temel sayfalar -------------------------------------------------------

def test_index_lists_seeded_movies(client):
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Matrix" in html
    assert "Parazit" in html


def test_seed_count(app):
    with app.app_context():
        assert 20 <= Movie.query.count() <= 30


def test_movie_detail(client):
    assert client.get("/film/1").status_code == 200
    assert client.get("/film/9999").status_code == 404


def test_search(client):
    html = client.get("/ara?q=matr").get_data(as_text=True)
    assert "Matrix" in html
    assert "Parazit" not in html


def test_search_wildcard_is_literal(client):
    # % joker olarak yorumlanmamalı -> tüm filmleri döndürmemeli
    html = client.get("/ara?q=%25").get_data(as_text=True)
    assert "0 sonuç" in html


# --- Kayıt / giriş --------------------------------------------------------

def test_register_and_login(client):
    assert "Kayıt başarılı" in register(client).get_data(as_text=True)
    assert "Hoş geldin, ali" in login(client).get_data(as_text=True)


def test_password_is_hashed(app, client):
    register(client)
    with app.app_context():
        user = User.query.filter_by(username="ali").one()
        assert user.password_hash != "guclu-sifre-2026"
        assert "guclu-sifre-2026" not in user.password_hash
        assert user.check_password("guclu-sifre-2026")


def test_wrong_password(client):
    register(client)
    html = login(client, password="yanlis-sifre").get_data(as_text=True)
    assert "Kullanıcı adı veya şifre hatalı" in html


def test_invalid_username_rejected(app, client):
    register(client, username="<script>")
    with app.app_context():
        assert User.query.count() == 0


def test_short_password_rejected(app, client):
    register(client, password="kisa")
    with app.app_context():
        assert User.query.count() == 0


def test_duplicate_username_rejected(client):
    register(client)
    assert "alınmış" in register(client).get_data(as_text=True)


def test_logout(client):
    register(client)
    login(client)
    html = client.post("/cikis", follow_redirects=True).get_data(as_text=True)
    assert "Çıkış yapıldı" in html


# --- Yorumlar ------------------------------------------------------------

def test_comment_requires_login(app, client):
    resp = client.post("/film/1/yorum", data={"body": "selam"})
    assert resp.status_code == 302
    assert "/giris" in resp.headers["Location"]
    with app.app_context():
        assert Comment.query.count() == 0


def test_add_comment(client):
    register(client)
    login(client)
    html = client.post(
        "/film/1/yorum", data={"body": "Harika film!"}, follow_redirects=True
    ).get_data(as_text=True)
    assert "Harika film!" in html


def test_empty_and_long_comment_rejected(app, client):
    register(client)
    login(client)
    client.post("/film/1/yorum", data={"body": "   "})
    client.post("/film/1/yorum", data={"body": "a" * 1001})
    with app.app_context():
        assert Comment.query.count() == 0


# --- Varsayılan XSS koruması (Jinja2 autoescape) --------------------------

def test_comment_script_is_removed(client):
    register(client)
    login(client)
    payload = "Güzel <script>alert('xss')</script>film"
    html = client.post(
        "/film/1/yorum", data={"body": payload}, follow_redirects=True
    ).get_data(as_text=True)
    assert "<script>alert" not in html
    assert "alert(&#39;xss&#39;)" not in html  # içerik de silinmeli
    assert "Güzel film" in html


def test_script_only_comment_rejected(app, client):
    # Temizlendikten sonra boş kalan yorum kaydedilmemeli
    register(client)
    login(client)
    client.post("/film/1/yorum", data={"body": "<script>alert(1)</script>"})
    with app.app_context():
        assert Comment.query.count() == 0


def test_search_reflected_xss_is_escaped(client):
    payload = '"><img src=x onerror=alert(1)>'
    html = client.get("/ara", query_string={"q": payload}).get_data(as_text=True)
    assert "<img src=x" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html


# --- Oturum / CSRF ---------------------------------------------------------

def test_session_cookie_flags(client):
    register(client)
    resp = client.post(
        "/giris", data={"username": "ali", "password": "guclu-sifre-2026"}
    )
    cookie = resp.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_csrf_blocks_post_without_token():
    app = create_app(
        {"TESTING": True, "SECRET_KEY": "test", "SQLALCHEMY_DATABASE_URI": "sqlite://"}
    )
    client = app.test_client()
    resp = client.post("/kayit", data={"username": "ali", "password": "guclu-sifre-2026"})
    assert resp.status_code == 400
    with app.app_context():
        assert User.query.count() == 0
        db.drop_all()
