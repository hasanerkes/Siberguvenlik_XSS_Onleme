"""Aşama 4: Demo modunun kilitleri ve 4 modun davranışı."""
import pytest

from app import create_app, db
from app.models import Comment

from .conftest import login, register

PAYLOAD = "<b>Kalın</b><img src=x onerror=alert(1)>"


@pytest.fixture
def demo_app():
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test",
            "SQLALCHEMY_DATABASE_URI": "sqlite://",
            "WTF_CSRF_ENABLED": False,
            "DEMO_MODE": True,
        }
    )
    yield app
    with app.app_context():
        db.drop_all()


@pytest.fixture
def demo_client(demo_app):
    client = demo_app.test_client()
    register(client)
    login(client)
    client.post("/film/1/yorum", data={"body": PAYLOAD})
    return client


# --- Kilitler ---------------------------------------------------------------

def test_demo_off_by_default(client):
    # Normal uygulamada (DEMO_MODE kapalı) demo adresleri hiç yok
    assert client.get("/demo/").status_code == 404
    assert client.get("/demo/film/1/zafiyetli").status_code == 404
    assert "DEMO MODU" not in client.get("/").get_data(as_text=True)


def test_demo_off_without_env(monkeypatch):
    monkeypatch.delenv("XSS_DEMO", raising=False)
    app = create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": "sqlite://"})
    assert app.config["DEMO_MODE"] is False


@pytest.mark.parametrize("addr", ["10.0.0.5", "192.168.1.20", "8.8.8.8"])
def test_demo_rejects_non_local(demo_app, addr):
    client = demo_app.test_client()
    for path in ["/demo/", "/demo/film/1/zafiyetli", "/demo/karsilastir/1"]:
        resp = client.get(path, environ_overrides={"REMOTE_ADDR": addr})
        assert resp.status_code == 404, path
    resp = client.post("/demo/sifirla", environ_overrides={"REMOTE_ADDR": addr})
    assert resp.status_code == 404


def test_demo_banner_shown(demo_app):
    html = demo_app.test_client().get("/").get_data(as_text=True)
    assert "DEMO MODU AÇIK" in html


def test_unknown_mode_404(demo_client):
    assert demo_client.get("/demo/film/1/yok-boyle-mod").status_code == 404


def test_reset_requires_post(demo_client):
    assert demo_client.get("/demo/sifirla").status_code == 405


# --- 4 mod ------------------------------------------------------------------

def _get(client, mode):
    return client.get(f"/demo/film/1/{mode}")


def test_mode_zafiyetli(demo_client):
    resp = _get(demo_client, "zafiyetli")
    assert "Content-Security-Policy" not in resp.headers
    assert "<img src=x onerror=alert(1)>" in resp.get_data(as_text=True)


def test_mode_sadece_csp(demo_client):
    resp = _get(demo_client, "sadece-csp")
    assert "script-src 'self'" in resp.headers["Content-Security-Policy"]
    # Zararlı HTML sayfada VAR; onu tarayıcıdaki CSP durduracak
    assert "<img src=x onerror=alert(1)>" in resp.get_data(as_text=True)


def test_mode_sadece_nh3(demo_client):
    resp = _get(demo_client, "sadece-nh3")
    html = resp.get_data(as_text=True)
    assert "Content-Security-Policy" not in resp.headers
    assert "onerror" not in html
    assert "<b>Kalın</b>" in html


def test_mode_guvenli(demo_client):
    resp = _get(demo_client, "guvenli")
    html = resp.get_data(as_text=True)
    assert "Content-Security-Policy" in resp.headers
    assert "onerror" not in html
    assert "<b>Kalın</b>" in html


def test_other_security_headers_kept_in_vulnerable_mode(demo_client):
    # Sadece CSP kapatılır; diğer başlıklar yerinde kalır
    resp = _get(demo_client, "zafiyetli")
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"


def test_csp_disable_does_not_leak_to_normal_pages(demo_client):
    _get(demo_client, "zafiyetli")
    for path in ["/", "/film/1", "/demo/"]:
        assert "Content-Security-Policy" in demo_client.get(path).headers, path


def test_normal_page_still_safe_in_demo_mode(demo_client):
    html = demo_client.get("/film/1").get_data(as_text=True)
    assert "onerror" not in html


# --- Yardımcı sayfalar ------------------------------------------------------

def test_compare_page_escapes_both_columns(demo_client):
    html = demo_client.get("/demo/karsilastir/1").get_data(as_text=True)
    assert "&lt;img src=x onerror=alert(1)&gt;" in html  # ham girdi, metin olarak
    assert "<img src=x onerror" not in html


def test_payload_list_is_escaped(demo_client):
    html = demo_client.get("/demo/").get_data(as_text=True)
    assert "<script>alert(" not in html
    assert "&lt;script&gt;alert(" in html


def test_redirect_payload_removed_by_nh3():
    from app.demo import REDIRECT_PAYLOAD
    from app.sanitizer import sanitize_comment

    assert "http-equiv" in REDIRECT_PAYLOAD
    assert sanitize_comment(REDIRECT_PAYLOAD).strip() == "Harika film!"


def test_redirect_target_page(demo_client, client):
    assert "kendi isteğiyle gelmedi" in demo_client.get("/demo/yonlendirildi").get_data(as_text=True)
    assert client.get("/demo/yonlendirildi").status_code == 404  # demo kapalıyken yok


def test_prepare_script_fills_demo_data(monkeypatch, tmp_path):
    """demo_hazirla.py: yorumlar listedeki sırayla görünür, tekrar çalıştırılabilir."""
    import demo_hazirla
    from app.demo import PAYLOADS
    from app.models import Movie

    app = create_app({"TESTING": True, "SECRET_KEY": "t",
                      "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'demo.db'}"})
    monkeypatch.setattr(demo_hazirla, "create_app", lambda: app)
    demo_hazirla.main()
    demo_hazirla.main()
    with app.app_context():
        assert [c.body for c in db.session.get(Movie, 1).comments] == [p for _, p in PAYLOADS]
        assert len(db.session.get(Movie, 2).comments) == 1


def test_reset_deletes_comments(demo_app, demo_client):
    demo_client.post("/demo/sifirla")
    with demo_app.app_context():
        assert Comment.query.count() == 0


def test_reset_requires_csrf_token():
    app = create_app(
        {"TESTING": True, "SECRET_KEY": "test",
         "SQLALCHEMY_DATABASE_URI": "sqlite://", "DEMO_MODE": True}
    )
    assert app.test_client().post("/demo/sifirla").status_code == 400
    with app.app_context():
        db.drop_all()
