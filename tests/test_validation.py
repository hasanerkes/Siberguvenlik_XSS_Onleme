"""Girdi doğrulama ve hata sayfaları."""
import pytest

from app import create_app
from app.models import Comment
from app.rate_limit import SWEEP_EVERY, RateLimiter
from app.validators import (
    MAX_COMMENT_LEN,
    check_comment,
    clean_search,
    clean_text,
    valid_username,
)

from .conftest import login, register


@pytest.mark.parametrize("name", ["ali", "Ali_34", "a" * 30, "___"])
def test_valid_usernames(name):
    assert valid_username(name)


@pytest.mark.parametrize("name", [
    "", "ab", "a" * 31, "ali veli", "<b>ali</b>", "ali'--", "ali\n", "\nali", "аli",  # son: Kiril а
])
def test_invalid_usernames(name):
    assert not valid_username(name)


@pytest.mark.parametrize("raw,expected", [
    ("a\x00b\x08c", "abc"),                    # kontrol karakterleri
    ("satır1\r\nsatır2\rsatır3", "satır1\nsatır2\nsatır3"),
    ("sekme\tkalır", "sekme\tkalır"),
    ("iyi \u202efilm", "iyi film"),            # yön değiştirme karakteri
    ("s\u0327eker", "şeker"),                  # NFC: s + çengel -> ş
    ("👨\u200d👩\u200d👧 aile filmi", "👨\u200d👩\u200d👧 aile filmi"),  # birleşik emoji bozulmaz
])
def test_clean_text(raw, expected):
    assert clean_text(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "   \n ", "\u200b\u200b", "&nbsp;", "&#8203;", "<b></b>", "<b> </b><br>",
    "<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "\u3164", "\u2800",
])
def test_comment_without_visible_text_rejected(raw):
    assert check_comment(raw)[1] == "Yorum boş olamaz."


@pytest.mark.parametrize("raw", ["İyi", "10/10", "👍", "<b>Süper</b>", "5 < 10", "a" * MAX_COMMENT_LEN])
def test_meaningful_comment_accepted(raw):
    assert check_comment(raw) == (raw, None)


def test_comment_over_limit_rejected():
    assert "en fazla" in check_comment("a" * (MAX_COMMENT_LEN + 1))[1]


def test_hidden_characters_not_stored(app, client):
    register(client)
    login(client)
    client.post("/film/1/yorum", data={"body": "güzel\x00 \u202efilm"})
    with app.app_context():
        assert Comment.query.one().body == "güzel film"


def test_search_is_cleaned_and_shortened(client):
    assert clean_search("  mat\x00rix  ") == "matrix"
    assert len(clean_search("a" * 500)) == 100
    assert "Matrix" in client.get("/ara?q=mat%00rix").get_data(as_text=True)


def test_comment_time_shown_in_turkey_time(app, client):
    from datetime import datetime

    from app import db

    register(client)
    login(client)
    client.post("/film/1/yorum", data={"body": "merhaba"})
    with app.app_context():
        Comment.query.one().created_at = datetime(2026, 12, 28, 22, 30)  # UTC
        db.session.commit()
    assert "29.12.2026 01:30" in client.get("/film/1").get_data(as_text=True)


# --- Hata sayfaları ----------------------------------------------------------

def test_404_page_does_not_reflect_url(client):
    resp = client.get("/<script>alert(1)</script>")
    html = resp.get_data(as_text=True)
    assert resp.status_code == 404
    assert "Sayfa bulunamadı" in html
    assert "alert(1)" not in html


def test_413_and_405_pages(client):
    assert "çok büyük" in client.post("/giris", data={"password": "a" * 100_000}).get_data(as_text=True)
    assert client.get("/cikis").status_code == 405


def test_500_page_hides_details():
    app = create_app({"TESTING": False, "SECRET_KEY": "t", "SQLALCHEMY_DATABASE_URI": "sqlite://"})

    @app.route("/patla")
    def boom():
        raise RuntimeError("gizli ayrıntı")

    resp = app.test_client().get("/patla")
    html = resp.get_data(as_text=True)
    assert resp.status_code == 500
    assert "Sunucu hatası" in html and "gizli" not in html and "Traceback" not in html
    assert "Content-Security-Policy" in resp.headers


def test_csrf_error_page_is_friendly():
    app = create_app({"TESTING": True, "SECRET_KEY": "t", "SQLALCHEMY_DATABASE_URI": "sqlite://"})
    resp = app.test_client().post("/giris", data={"username": "ali"})
    assert resp.status_code == 400
    assert "Form doğrulanamadı" in resp.get_data(as_text=True)


# --- İstek sınırlayıcı belleği -------------------------------------------------

def test_rate_limiter_forgets_expired_keys():
    """Her istekte farklı kullanıcı adı gönderen biri belleği dolduramamalı."""
    now = [0.0]
    rl = RateLimiter(clock=lambda: now[0])
    for i in range(SWEEP_EVERY * 10):
        now[0] += 1
        rl.hit(f"giris-kullanici:{i}", 5, 60)
    assert len(rl._events) <= SWEEP_EVERY + 60


def test_sweep_keeps_active_lock():
    now = [0.0]
    rl = RateLimiter(clock=lambda: now[0])
    rl.hit("kilitli", 1, 900)
    for i in range(SWEEP_EVERY * 2):
        rl.hit(f"k{i}", 5, 60)
    now[0] = 100
    for i in range(SWEEP_EVERY):
        rl.hit(f"m{i}", 5, 60)
    assert rl.is_blocked("kilitli", 1, 900)
