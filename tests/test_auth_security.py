"""Kimlik doğrulama ve kötüye kullanım korumaları: şifre politikası,
kaba kuvvet koruması, istek sınırları, oturum ve önbellek ayarları."""
import pytest

from app.models import Comment, User
from app.password_policy import MAX_PASSWORD_LEN, MIN_PASSWORD_LEN, check_password
from app.rate_limit import RateLimiter
from app.routes import LOGIN_FAIL_PER_IP, LOGIN_FAIL_PER_USER

from .conftest import login, register


# --- Şifre politikası ----------------------------------------------------

@pytest.mark.parametrize("pw", [
    "kisa1",                      # çok kısa
    "a" * (MIN_PASSWORD_LEN - 1),
    "x" * (MAX_PASSWORD_LEN + 1),  # DoS sınırı
    "123456789012345",            # yaygın
    "Password1234567",            # yaygın (büyük/küçük harf duyarsız)
    "galatasaray1905",            # yaygın (TR)
    "aaaaaaaaaaaaaaaa",           # tek karakter tekrarı
    "abababababababab",           # 4'ten az farklı karakter
    "sifresifresifre",            # aynı parçanın tekrarı
])
def test_weak_passwords_rejected(pw):
    assert check_password(pw, "ali") is not None


def test_password_cannot_contain_username():
    assert check_password("superMehmet2024", "mehmet") is not None


def test_strong_password_accepted():
    assert check_password("mor-kedi-balkonda-uyur", "ali") is None


def test_register_rejects_common_password(app, client):
    html = register(client, password="password1234567").get_data(as_text=True)
    assert "çok yaygın" in html
    with app.app_context():
        assert User.query.count() == 0


def test_username_case_insensitive_unique(app, client):
    register(client, username="ali")
    html = register(client, username="ALI", password="baska-guclu-sifre").get_data(as_text=True)
    assert "alınmış" in html
    with app.app_context():
        assert User.query.count() == 1


def test_login_case_insensitive(client):
    register(client, username="Ali")
    assert "Hoş geldin, Ali" in login(client, username="ali").get_data(as_text=True)


# --- Kaba kuvvet (brute force) koruması ----------------------------------

def test_account_locked_after_failed_logins(client):
    register(client)
    for _ in range(LOGIN_FAIL_PER_USER[0]):
        resp = login(client, password="yanlis-sifre-123")
        assert resp.status_code == 200
    # Kilitliyken DOĞRU şifre bile kabul edilmez.
    resp = login(client)
    assert resp.status_code == 429
    assert "Çok fazla deneme" in resp.get_data(as_text=True)
    assert int(resp.headers["Retry-After"]) > 0


def test_lockout_message_same_for_unknown_user(client):
    """Kilit mesajı kullanıcının var olup olmadığını ele vermemeli."""
    for _ in range(LOGIN_FAIL_PER_USER[0]):
        login(client, username="olmayan_kullanici", password="yanlis-sifre-123")
    resp = login(client, username="olmayan_kullanici", password="yanlis-sifre-123")
    assert resp.status_code == 429


def test_ip_limit_across_many_usernames(client):
    """Tek IP'den farklı kullanıcı adlarıyla deneme (password spraying)."""
    for i in range(LOGIN_FAIL_PER_IP[0]):
        login(client, username=f"kurban{i}", password="yanlis-sifre-123")
    assert login(client, username="baska_biri", password="x" * 12).status_code == 429


def test_successful_login_resets_user_counter(client):
    register(client)
    for _ in range(LOGIN_FAIL_PER_USER[0] - 1):
        login(client, password="yanlis-sifre-123")
    assert "Hoş geldin" in login(client).get_data(as_text=True)
    client.post("/cikis")
    # Sayaç sıfırlandığı için tekrar hatalı deneme hakkı var.
    assert login(client, password="yanlis-sifre-123").status_code == 200


def test_failed_login_is_logged_safely(client, caplog):
    login(client, username="ali\nSAHTE LOG", password="yanlis-sifre-123")
    assert any("Hatalı giriş" in r.getMessage() for r in caplog.records)
    assert not any("\nSAHTE LOG" in r.getMessage() for r in caplog.records)


def test_login_timing_uses_dummy_hash(client, monkeypatch):
    """Var olmayan kullanıcıda da hash doğrulaması yapılmalı (timing attack)."""
    import app.routes as routes

    calls = []
    real = routes.check_password_hash
    monkeypatch.setattr(routes, "check_password_hash", lambda h, p: calls.append(1) or real(h, p))
    login(client, username="olmayan_kullanici", password="yanlis-sifre-123")
    assert calls == [1]


# --- Diğer istek sınırları -----------------------------------------------

def test_register_rate_limited_per_ip(client):
    for i in range(5):
        register(client, username=f"kullanici{i}", password="cok-guclu-bir-sifre")
    resp = register(client, username="kullanici99", password="cok-guclu-bir-sifre")
    assert resp.status_code == 429


def test_comment_rate_limited(app, client):
    register(client)
    login(client)
    for i in range(5):
        client.post("/film/1/yorum", data={"body": f"yorum {i}"})
    html = client.post("/film/1/yorum", data={"body": "spam"}, follow_redirects=True).get_data(as_text=True)
    assert "Çok hızlı" in html
    with app.app_context():
        assert Comment.query.count() == 5


def test_csp_report_rate_limited(client, caplog):
    for _ in range(40):
        client.post("/csp-rapor", data="{}", content_type="application/csp-report")
    logged = [r for r in caplog.records if "CSP ihlali" in r.getMessage()]
    assert len(logged) == 30


def test_rate_limiter_window_expires():
    now = [0.0]
    rl = RateLimiter(clock=lambda: now[0])
    assert rl.hit("k", 2, 10) and rl.hit("k", 2, 10)
    assert not rl.hit("k", 2, 10)
    assert rl.is_blocked("k", 2, 10)
    now[0] = 10.5
    assert not rl.is_blocked("k", 2, 10)
    assert rl.hit("k", 2, 10)


# --- Oturum ve önbellek --------------------------------------------------

def test_session_has_expiry(client):
    register(client)
    resp = client.post("/giris", data={"username": "ali", "password": "guclu-sifre-2026"})
    cookie = resp.headers["Set-Cookie"]
    assert "Expires=" in cookie


def test_dynamic_pages_not_cached(client):
    assert client.get("/").headers["Cache-Control"] == "no-store"
    assert client.get("/giris").headers["Cache-Control"] == "no-store"


def test_static_files_cacheable(client):
    assert "no-store" not in client.get("/static/style.css").headers.get("Cache-Control", "")


def test_stale_session_for_deleted_user_cleared(app, client):
    from app import db

    register(client)
    login(client)
    with app.app_context():
        db.session.delete(User.query.filter_by(username="ali").first())
        db.session.commit()
    html = client.get("/").get_data(as_text=True)
    assert "Giriş Yap" in html
