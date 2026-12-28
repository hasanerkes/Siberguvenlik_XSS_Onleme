"""Oturum yönetimi: sunucuda iptal, mutlak süre, şifre değişikliği."""
import pytest

from app import sessions
from app.models import LoginSession, User
from app.routes import LOGIN_FAIL_PER_USER

from .conftest import login, register

NEW_PASSWORD = "sari-lale-tarlasi-7"


def cookie_of(client):
    return client.get_cookie("session").value


def client_with(app, cookie):
    """Çerezin kopyasını kullanan ikinci bir tarayıcı (saldırgan)."""
    other = app.test_client()
    other.set_cookie("session", cookie)
    return other


def is_logged_in(client):
    return client.get("/hesap").status_code == 200


@pytest.fixture
def user_client(client):
    register(client)
    login(client)
    return client


@pytest.fixture
def clock(monkeypatch):
    now = [1_800_000_000]
    monkeypatch.setattr(sessions, "_now", lambda: now[0])
    return now


def test_copied_cookie_works_before_logout(app, user_client):
    """Kontrol grubu: kopya çerez çıkıştan ÖNCE gerçekten çalışır."""
    assert is_logged_in(client_with(app, cookie_of(user_client)))


def test_copied_cookie_rejected_after_logout(app, user_client):
    stolen = cookie_of(user_client)
    user_client.post("/cikis")
    attacker = client_with(app, stolen)
    assert not is_logged_in(attacker)
    resp = attacker.post("/film/1/yorum", data={"body": "çalıntı oturum"})
    assert "/giris" in resp.headers["Location"]


def test_session_has_absolute_expiry(client, clock):
    """Sürekli kullanılan oturum da girişten 2 saat sonra biter."""
    register(client)
    login(client)
    for _ in range(7):
        clock[0] += 17 * 60
        assert is_logged_in(client)     # 119. dakikaya kadar açık
    clock[0] += 60
    assert not is_logged_in(client)     # 120. dakika


def test_login_rotates_session_token(app, user_client):
    old = cookie_of(user_client)
    login(user_client)
    assert cookie_of(user_client) != old
    assert not is_logged_in(client_with(app, old))


def test_only_token_hash_is_stored(app, user_client):
    with user_client.session_transaction() as s:
        token = s["sid"]
    with app.app_context():
        record = LoginSession.query.one()
        assert token != record.token_hash
        assert len(record.token_hash) == 64


@pytest.mark.parametrize("value", ["uydurma-anahtar", "", 12345, None, ["liste"]])
def test_unknown_token_is_not_logged_in(client, value):
    with client.session_transaction() as s:
        s["sid"] = value
    assert not is_logged_in(client)


def test_logout_keeps_other_devices(app, user_client):
    phone = app.test_client()
    login(phone)
    user_client.post("/cikis")
    assert is_logged_in(phone)


def test_logout_all_closes_every_device(app, user_client):
    phone = app.test_client()
    login(phone)
    user_client.post("/cikis/hepsi")
    assert not is_logged_in(phone)
    assert not is_logged_in(user_client)


def test_logout_all_does_not_affect_other_users(app, user_client):
    other = app.test_client()
    register(other, username="veli", password="mavi-deniz-kumsal")
    login(other, username="veli", password="mavi-deniz-kumsal")
    user_client.post("/cikis/hepsi")
    assert is_logged_in(other)


def test_expired_records_are_cleaned_on_login(app, client, clock):
    register(client)
    login(client)
    clock[0] += 3 * 3600
    login(app.test_client())
    with app.app_context():
        assert LoginSession.query.count() == 1


def test_account_page_requires_login(client):
    assert client.get("/hesap").status_code == 302
    assert client.post("/hesap/sifre").status_code == 302
    assert client.post("/cikis/hepsi").status_code == 302


def test_account_page_shows_session_count(app, user_client):
    login(app.test_client())
    html = user_client.get("/hesap").get_data(as_text=True)
    assert "Açık oturum sayısı: <strong>2</strong>" in html


# --- Şifre değiştirme --------------------------------------------------------

def change(client, current="guclu-sifre-2026", new=NEW_PASSWORD):
    return client.post("/hesap/sifre", data={"current": current, "new": new},
                       follow_redirects=True).get_data(as_text=True)


def test_change_password_closes_other_devices(app, user_client):
    stolen = cookie_of(user_client)
    phone = app.test_client()
    login(phone)
    assert "Şifreniz değiştirildi" in change(user_client)
    assert is_logged_in(user_client)            # bu tarayıcı açık kalır
    assert not is_logged_in(phone)
    assert not is_logged_in(client_with(app, stolen))
    assert "Hoş geldin" in login(app.test_client(), password=NEW_PASSWORD).get_data(as_text=True)


def test_change_password_needs_current_password(app, user_client):
    assert "Mevcut şifre hatalı" in change(user_client, current="yanlis-sifre-123")
    with app.app_context():
        assert User.query.one().check_password("guclu-sifre-2026")


def test_change_password_applies_policy(app, user_client):
    assert "en az" in change(user_client, new="kisa")
    with app.app_context():
        assert User.query.one().check_password("guclu-sifre-2026")


def test_change_password_guessing_is_locked(user_client):
    for _ in range(LOGIN_FAIL_PER_USER[0]):
        change(user_client, current="yanlis-sifre-123")
    assert "Çok fazla deneme" in change(user_client)  # doğru şifre de reddedilir


def test_overlong_password_is_not_truncated_on_login(client):
    """İlk 128 karakteri doğru olan daha uzun bir şifre kabul edilmemeli."""
    pw = ("mor-kedi-balkonda-uyur-" * 6)[:127] + "x"
    assert "Kayıt başarılı" in register(client, password=pw).get_data(as_text=True)
    assert "hatalı" in login(client, password=pw + "fazla").get_data(as_text=True)
    assert "Hoş geldin" in login(client, password=pw).get_data(as_text=True)
