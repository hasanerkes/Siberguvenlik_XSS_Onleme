"""Hesap güvenliği ve arayüz için ek testler.

test_auth_security.py temel senaryoları kapsar; bu dosya sınır değerleri,
istek sınırlayıcının iç davranışını, giriş/kayıt akışındaki kenar
durumlarını ve arayüzün (afişler, film sayfaları) güvenlik kurallarını
bozmadan çalıştığını denetler.
"""
import os
import threading

import pytest

from app import db
from app.models import Comment, Movie, User
from app.password_policy import COMMON_PASSWORDS, MAX_PASSWORD_LEN, MIN_PASSWORD_LEN, check_password
from app.rate_limit import RateLimiter
from app.routes import COMMENT_PER_USER, LOGIN_FAIL_PER_IP, LOGIN_FAIL_PER_USER
from app.seed import FILMS, movie_meta

from .conftest import login, register

POSTER_DIR = os.path.join(os.path.dirname(__file__), "..", "app", "static", "posters")


def fake_clock(app):
    """Uygulamanın sayacını, zamanı elle ilerletilebilen bir sayaçla değiştirir."""
    now = [1000.0]
    app.extensions["rate_limiter"] = RateLimiter(clock=lambda: now[0])
    return now


# --- Şifre politikası: sınır değerleri -------------------------------------

def test_password_exactly_min_length_accepted():
    assert check_password("kbcdefghijlmnop"[:MIN_PASSWORD_LEN], "ali") is None


def test_password_one_below_min_rejected():
    assert "en az" in check_password("kbcdefghijlmnop"[: MIN_PASSWORD_LEN - 1], "ali")


def test_password_exactly_max_length_accepted():
    pw = ("abcd" * 40)[: MAX_PASSWORD_LEN - 1] + "x"
    assert check_password(pw, "ali") is None


def test_password_one_above_max_rejected():
    pw = ("abcd" * 40)[: MAX_PASSWORD_LEN + 1]
    assert "en fazla" in check_password(pw, "ali")


@pytest.mark.parametrize("pw", [
    "GALATASARAY1905", "Galatasaray1905", "PassWord1234567", "QWERTYUIOPASDFG", "MustafaKemal1881",
])
def test_common_password_check_ignores_case(pw):
    assert "yaygın" in check_password(pw, "ali")


def test_common_password_list_respects_min_length():
    """Listede sınırdan kısa şifre olması gereksiz olurdu (zaten reddedilir)."""
    assert all(len(p) >= MIN_PASSWORD_LEN for p in COMMON_PASSWORDS)


def test_min_length_follows_nist_rev4():
    """NIST SP 800-63B-4: tek faktörlü şifre en az 15 karakter olmalı."""
    assert MIN_PASSWORD_LEN >= 15


@pytest.mark.parametrize("pw", ["sifresifresifre", "Abcd1Abcd1Abcd1Abcd1", "abcdefghabcdefgh"])
def test_repeated_pattern_rejected(pw):
    assert "tekrar" in check_password(pw, "ali")


@pytest.mark.parametrize("pw", [
    "mor-kedi-balkonda-uyur",
    "çılgın şövalye öğleden sonra",   # Türkçe karakter ve boşluk serbest
    "Tr3n!Gece#Yarısı",
    "kahve ve kitap 2026",
    "x7#Kq9!mZ2@pLw4",                 # parola yöneticisi tarzı
])
def test_strong_passwords_accepted(pw):
    assert check_password(pw, "ali") is None


@pytest.mark.parametrize("username,pw", [
    ("mehmet", "MEHMET-sifresi-uzun"),
    ("Ayse_K", "benim-adim-ayse_k-x"),
    ("ali", "xxALIxx-guclu-sifre"),
])
def test_password_containing_username_rejected_case_insensitive(username, pw):
    assert "kullanıcı adınızı" in check_password(pw, username)


def test_password_without_username_context():
    assert check_password("mor-kedi-balkonda-uyur") is None


def test_three_distinct_characters_rejected():
    assert "farklı karakter" in check_password("abcabcabcabcabcabc", "ali")


def test_four_distinct_characters_accepted():
    assert check_password("abcdaabbccddabcd", "ali") is None


# --- İstek sınırlayıcı (RateLimiter) ---------------------------------------

def test_limiter_keys_are_independent():
    rl = RateLimiter(clock=lambda: 0.0)
    assert rl.hit("a", 1, 10)
    assert not rl.hit("a", 1, 10)
    assert rl.hit("b", 1, 10)


def test_limiter_reset_clears_key():
    rl = RateLimiter(clock=lambda: 0.0)
    rl.hit("a", 1, 10)
    rl.reset("a")
    assert not rl.is_blocked("a", 1, 10)
    assert rl.hit("a", 1, 10)


def test_limiter_reset_unknown_key_is_safe():
    RateLimiter().reset("hic-olmayan")


def test_is_blocked_does_not_record_event():
    rl = RateLimiter(clock=lambda: 0.0)
    for _ in range(10):
        assert not rl.is_blocked("a", 1, 10)
    assert rl.hit("a", 1, 10)


def test_rejected_hit_does_not_extend_lockout():
    """Kilitliyken yapılan denemeler kilidi uzatmamalı (sonsuz kilit olmaz)."""
    now = [0.0]
    rl = RateLimiter(clock=lambda: now[0])
    rl.hit("a", 1, 10)
    for t in (1, 5, 9):
        now[0] = t
        assert not rl.hit("a", 1, 10)
    now[0] = 10.0
    assert rl.hit("a", 1, 10)


def test_retry_after_counts_down():
    now = [0.0]
    rl = RateLimiter(clock=lambda: now[0])
    rl.hit("a", 1, 60)
    first = rl.retry_after("a", 60)
    now[0] = 30.0
    assert 0 < rl.retry_after("a", 60) < first


def test_retry_after_unknown_key_is_zero():
    assert RateLimiter().retry_after("yok", 60) == 0


def test_sliding_window_drops_only_old_events():
    now = [0.0]
    rl = RateLimiter(clock=lambda: now[0])
    rl.hit("a", 2, 10)          # t=0
    now[0] = 6.0
    rl.hit("a", 2, 10)          # t=6
    now[0] = 10.0               # t=0 düştü, t=6 duruyor
    assert rl.hit("a", 2, 10)
    assert not rl.hit("a", 2, 10)


def test_limiter_is_thread_safe():
    """Eşzamanlı isteklerde sınır aşılmamalı (yarış durumu yok)."""
    rl = RateLimiter()
    results = []
    lock = threading.Lock()

    def worker():
        ok = rl.hit("ortak", 50, 60)
        with lock:
            results.append(ok)

    threads = [threading.Thread(target=worker) for _ in range(200)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 50


def test_each_app_has_own_limiter(app):
    from app import create_app

    other = create_app({"TESTING": True, "SECRET_KEY": "x", "SQLALCHEMY_DATABASE_URI": "sqlite://"})
    assert other.extensions["rate_limiter"] is not app.extensions["rate_limiter"]


# --- Giriş akışı -----------------------------------------------------------

def test_lockout_expires_after_window(app, client):
    now = fake_clock(app)
    register(client)
    for _ in range(LOGIN_FAIL_PER_USER[0]):
        login(client, password="yanlis-sifre-123")
    assert login(client).status_code == 429
    now[0] += LOGIN_FAIL_PER_USER[1] + 1
    assert "Hoş geldin" in login(client).get_data(as_text=True)


def test_lockout_of_one_user_does_not_block_others(client):
    register(client, username="ali")
    register(client, username="veli", password="mavi-deniz-kumsal")
    for _ in range(LOGIN_FAIL_PER_USER[0]):
        login(client, username="ali", password="yanlis-sifre-123")
    assert login(client, username="ali").status_code == 429
    html = login(client, username="veli", password="mavi-deniz-kumsal").get_data(as_text=True)
    assert "Hoş geldin, veli" in html


def test_lockout_key_ignores_username_case(client):
    """ALI, Ali, ali aynı hesaptır; büyük/küçük harf değiştirerek kilit aşılamaz."""
    register(client)
    for name in ("ali", "ALI", "Ali", "aLi", "alI"):
        login(client, username=name, password="yanlis-sifre-123")
    assert login(client, username="ali").status_code == 429


def test_lockout_message_shows_correct_minutes(app, client):
    fake_clock(app)
    for _ in range(LOGIN_FAIL_PER_USER[0]):
        login(client, username="kimse", password="yanlis-sifre-123")
    html = login(client, username="kimse", password="yanlis-sifre-123").get_data(as_text=True)
    assert "15 dakika" in html


def test_ip_lockout_returns_retry_after(client):
    for i in range(LOGIN_FAIL_PER_IP[0]):
        login(client, username=f"k{i}", password="yanlis-sifre-123")
    resp = login(client, username="yeni", password="yanlis-sifre-123")
    assert resp.status_code == 429
    assert 0 < int(resp.headers["Retry-After"]) <= LOGIN_FAIL_PER_IP[1] + 1


def test_successful_logins_do_not_count_as_failures(client):
    register(client)
    for _ in range(LOGIN_FAIL_PER_USER[0] + 3):
        assert login(client).status_code == 200
        client.post("/cikis")


def test_login_clears_previous_session_data(client):
    """Session fixation: girişten önceki oturum verisi girişten sonra kalmamalı."""
    register(client)
    with client.session_transaction() as s:
        s["saldirganin_verisi"] = "x"
    login(client)
    with client.session_transaction() as s:
        assert "saldirganin_verisi" not in s
        assert "sid" in s


def test_login_session_is_permanent_with_two_hour_limit(app, client):
    register(client)
    login(client)
    with client.session_transaction() as s:
        assert s.permanent
    assert app.permanent_session_lifetime.total_seconds() == 2 * 60 * 60


def test_login_with_surrounding_spaces_in_username(client):
    register(client)
    assert "Hoş geldin" in login(client, username="  ali  ").get_data(as_text=True)


def test_long_password_on_login_rejected_not_crashing(client):
    resp = login(client, password="a" * 20_000)
    assert resp.status_code == 200
    assert "hatalı" in resp.get_data(as_text=True)


def test_oversized_request_body_rejected(client):
    """64 KB üstü istek gövdesi işlenmeden reddedilir (DoS önlemi)."""
    assert login(client, password="a" * 100_000).status_code == 413


def test_logout_requires_post(client):
    register(client)
    login(client)
    assert client.get("/cikis").status_code == 405
    with client.session_transaction() as s:
        assert "sid" in s


def test_logout_clears_session(client):
    register(client)
    login(client)
    client.post("/cikis")
    with client.session_transaction() as s:
        assert "sid" not in s


def test_comment_post_redirects_to_login_when_logged_out(client):
    resp = client.post("/film/1/yorum", data={"body": "merhaba"})
    assert resp.status_code == 302
    assert "/giris" in resp.headers["Location"]


def test_comment_limit_window_expires(app, client):
    now = fake_clock(app)
    register(client)
    login(client)
    for i in range(COMMENT_PER_USER[0]):
        client.post("/film/1/yorum", data={"body": f"yorum {i}"})
    now[0] += COMMENT_PER_USER[1] + 1
    client.post("/film/1/yorum", data={"body": "bekledikten sonra"})
    with app.app_context():
        assert Comment.query.count() == COMMENT_PER_USER[0] + 1


def test_comment_limit_is_per_user(app, client):
    register(client, username="ali")
    register(client, username="veli", password="mavi-deniz-kumsal")
    login(client, username="ali")
    for i in range(COMMENT_PER_USER[0]):
        client.post("/film/1/yorum", data={"body": f"ali {i}"})
    client.post("/cikis")
    login(client, username="veli", password="mavi-deniz-kumsal")
    client.post("/film/1/yorum", data={"body": "veli yazıyor"})
    with app.app_context():
        assert Comment.query.filter(Comment.body == "veli yazıyor").count() == 1


# --- Kayıt akışı -----------------------------------------------------------

@pytest.mark.parametrize("username", [
    "<script>",
    "ali veli",
    "ab",
    "a" * 31,
    "ali\"onmouseover",
    "çağlar",
    "ali;DROP",
    "",
])
def test_register_rejects_invalid_usernames(app, client, username):
    html = register(client, username=username, password="cok-guclu-bir-sifre").get_data(as_text=True)
    assert "3-30 karakter" in html
    with app.app_context():
        assert User.query.count() == 0


def test_register_rejects_password_with_username(app, client):
    html = register(client, username="mehmet", password="mehmet-guclu-sifre").get_data(as_text=True)
    assert "kullanıcı adınızı" in html
    with app.app_context():
        assert User.query.count() == 0


def test_register_rejects_too_long_password(app, client):
    register(client, password="ab12" * 40)
    with app.app_context():
        assert User.query.count() == 0


def test_failed_registrations_do_not_consume_ip_limit(app, client):
    """Yanlış girilen formlar sayılmaz; sadece başarılı kayıtlar sınıra işler."""
    for _ in range(10):
        register(client, username="x", password="kisa")
    assert register(client, username="gercek", password="cok-guclu-bir-sifre").status_code == 200
    with app.app_context():
        assert User.query.count() == 1


def test_register_page_shows_password_rules(client):
    html = client.get("/kayit").get_data(as_text=True)
    assert f'minlength="{MIN_PASSWORD_LEN}"' in html
    assert f'maxlength="{MAX_PASSWORD_LEN}"' in html


# --- Arayüz: afişler ve film sayfaları -------------------------------------

@pytest.mark.parametrize("film", FILMS, ids=[f[4] for f in FILMS])
def test_every_film_has_real_poster(film):
    """Her filmin afişi sitenin kendi dosyasıdır (CSP img-src 'self')."""
    slug = film[4]
    files = [f for f in os.listdir(POSTER_DIR) if os.path.splitext(f)[0] == slug]
    assert files, f"{slug} için afiş yok"
    path = os.path.join(POSTER_DIR, files[0])
    assert os.path.getsize(path) > 5_000  # boş/bozuk dosya değil


@pytest.mark.parametrize("film", FILMS, ids=[f[4] for f in FILMS])
def test_every_film_page_renders_poster_and_meta(app, client, film):
    title, year, _, _, slug, genres, _ = film
    with app.app_context():
        movie_id = Movie.query.filter_by(title=title).one().id
    html = client.get(f"/film/{movie_id}").get_data(as_text=True)
    assert f"/static/posters/{slug}." in html
    assert str(year) in html
    for g in genres:
        assert g in html


def test_unknown_movie_uses_placeholder(app):
    with app.test_request_context():
        meta = movie_meta(Movie(title="Listede Olmayan Film", year=2000, director="x", description="x"))
    assert meta["poster"] == "posters/placeholder.svg"
    assert meta["genres"] == [] and meta["runtime"] is None


def test_runtime_format(app):
    with app.test_request_context():
        meta = movie_meta(Movie(title="Esaretin Bedeli"))
    assert meta["runtime"] == "2s 22dk"


def test_featured_film_is_most_commented(app, client):
    register(client)
    login(client)
    with app.app_context():
        target = Movie.query.filter_by(title="Kış Uykusu").one().id
    client.post(f"/film/{target}/yorum", data={"body": "Çok güzel bir film"})
    html = client.get("/").get_data(as_text=True)
    hero = html.split('class="hero', 1)[1].split("</section>", 1)[0]
    assert "Kış Uykusu" in hero


def test_poster_served_with_security_headers(client):
    resp = client.get("/static/posters/placeholder.svg")
    assert resp.status_code == 200
    assert resp.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"


def test_svg_placeholder_has_no_script():
    """SVG dosyası script taşıyabilir; kendi afişimizde olmamalı."""
    svg = open(os.path.join(POSTER_DIR, "placeholder.svg"), encoding="utf-8").read().lower()
    assert "<script" not in svg and "onload" not in svg and "javascript:" not in svg


def test_movie_title_with_html_is_escaped(app, client):
    """Film başlığı da sayfaya basılır; içinde HTML olsa kaçışlanmalı."""
    with app.app_context():
        m = Movie(title="<img src=x onerror=alert(1)>", year=2000, director="d", description="d")
        db.session.add(m)
        db.session.commit()
        mid = m.id
    html = client.get(f"/film/{mid}").get_data(as_text=True)
    assert "<img src=x onerror" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html


def test_search_results_show_posters(client):
    html = client.get("/ara?q=Nolan").get_data(as_text=True) + client.get("/ara?q=Kara").get_data(as_text=True)
    assert "/static/posters/kara-sovalye." in html


# --- Önbellek ve başlıklar -------------------------------------------------

@pytest.mark.parametrize("path", ["/", "/film/1", "/ara?q=a", "/giris", "/kayit", "/olmayan-sayfa"])
def test_dynamic_pages_are_no_store(client, path):
    assert client.get(path).headers["Cache-Control"] == "no-store"


def test_logged_in_page_not_cached(client):
    register(client)
    login(client)
    assert client.get("/").headers["Cache-Control"] == "no-store"


def test_csp_has_trusted_types(client):
    csp = client.get("/").headers["Content-Security-Policy"]
    assert "require-trusted-types-for 'script'" in csp
    assert "trusted-types 'none'" in csp
