"""Gerçek tarayıcı testi: XSS payload'ları tarayıcıda çalışıyor mu?

Diğer testler sunucunun ne gönderdiğini denetler (HTML ve başlıklar).
Bu dosya ise tarayıcının o yanıtla ne YAPTIĞINI ölçer: sayfa Chrome'da
açılır, alert() kutuları ve CSP ihlalleri sayılır.

Kontrol grubu: "zafiyetli" modda (nh3 ve CSP kapalı) payload'lar GERÇEKTEN
çalışmalıdır. Çalışmasalardı diğer modlardaki "0 alert" sonucu hiçbir şey
kanıtlamazdı.

Çalıştırmak için (isteğe bağlı bağımlılık):
    pip install -r requirements-dev.txt
Bilgisayardaki Google Chrome kullanılır; Chrome yoksa Playwright'ın kendi
Chromium'u denenir (python -m playwright install chromium). İkisi de yoksa
testler atlanır (skip).

Firefox ve Safari motoru (WebKit) ile de çalıştırmak için:
    python -m playwright install firefox webkit
    XSS_TARAYICILAR=chromium,firefox,webkit python -m pytest tests/test_browser_csp.py -s
(PowerShell: önce $env:XSS_TARAYICILAR="chromium,firefox,webkit")
"""
import os
import threading
from urllib.parse import urlencode

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

from werkzeug.serving import make_server  # noqa: E402

from app import create_app, db  # noqa: E402
from app.demo import PAYLOADS, REDIRECT_PAYLOAD  # noqa: E402
from app.models import Comment, Movie, User  # noqa: E402
from app.sanitizer import sanitize_comment  # noqa: E402

WAIT_MS = 1500  # olayların (onerror, CSP raporu) tetiklenmesi için bekleme
ENGINES = os.environ.get("XSS_TARAYICILAR", "chromium").split(",")
MODES = ("zafiyetli", "sadece-csp", "sadece-nh3", "guvenli")

# CSP ihlallerini konsol metninden değil, tarayıcının standart olayından sayar;
# konsol mesajları her tarayıcıda farklıdır.
COUNT_VIOLATIONS = """
window.__ihlal = 0;
document.addEventListener('securitypolicyviolation', () => { window.__ihlal++; });
"""


@pytest.fixture(scope="module")
def base_url(tmp_path_factory):
    dbfile = tmp_path_factory.mktemp("db") / "tarayici.db"
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "tarayici-testi",
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{dbfile}",
        "DEMO_MODE": True,
    })
    with app.app_context():
        user = User(username="saldirgan")
        user.set_password("tarayici-testi-sifresi")
        db.session.add(user)
        movie = db.session.get(Movie, 1)
        for _, payload in PAYLOADS:
            db.session.add(Comment(body=payload, body_html=sanitize_comment(payload),
                                   user=user, movie=movie))
        # Film 2: JavaScript kullanmayan yönlendirme saldırısı
        db.session.add(Comment(body=REDIRECT_PAYLOAD, body_html=sanitize_comment(REDIRECT_PAYLOAD),
                               user=user, movie=db.session.get(Movie, 2)))
        db.session.commit()

    server = make_server("127.0.0.1", 0, app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


@pytest.fixture(scope="module", params=ENGINES)
def browser(request):
    engine = request.param.strip()
    pw = sync_api.sync_playwright().start()
    br = None
    for kwargs in ({"channel": "chrome"}, {}) if engine == "chromium" else ({},):
        try:
            br = getattr(pw, engine).launch(headless=True, **kwargs)
            break
        except Exception:
            continue
    if br is None:
        pw.stop()
        pytest.skip(f"{engine} bulunamadı")
    yield br
    br.close()
    pw.stop()


def visit(browser, url):
    """Sayfayı açar; açılan alert kutularını, CSP ihlallerini ve CSP rapor
    isteklerini sayar. Alert kutuları otomatik kapatılır."""
    page = browser.new_page()
    page.add_init_script(COUNT_VIOLATIONS)
    result = {"alerts": [], "csp_reports": 0}

    def on_dialog(d):
        result["alerts"].append(d.message)
        d.dismiss()

    page.on("dialog", on_dialog)
    page.on("request", lambda r: result.__setitem__(
        "csp_reports", result["csp_reports"] + r.url.endswith("/csp-rapor")))
    page.goto(url)
    page.wait_for_timeout(WAIT_MS)
    result["csp_errors"] = page.evaluate("window.__ihlal")
    # Payload HTML'i sayfada duruyor mu? (CSP'nin engellediğini kanıtlamak için)
    result["onerror_in_dom"] = page.locator("img[onerror]").count()
    # Sayfa tahrifatı: inline style uygulandı mı?
    deface = page.get_by_text("Bu site hacklendi!").first
    result["deface_position"] = deface.evaluate("e => getComputedStyle(e).position")
    page.close()
    return result


def test_vulnerable_mode_really_executes_payloads(browser, base_url):
    """Kontrol grubu: koruma yokken saldırılar gerçekten çalışır."""
    r = visit(browser, f"{base_url}/demo/film/1/zafiyetli")
    assert len(r["alerts"]) >= 3, r  # <script>, 2x <img onerror>, <svg onload>
    assert r["deface_position"] == "fixed"  # tahrifat ekranı kapladı


def test_csp_alone_blocks_execution(browser, base_url):
    """nh3 KAPALI: zararlı HTML sayfada var, ama CSP tarayıcıda engeller."""
    r = visit(browser, f"{base_url}/demo/film/1/sadece-csp")
    assert r["onerror_in_dom"] >= 1  # payload gerçekten sayfada
    assert r["alerts"] == []         # ama çalışmadı
    assert r["csp_errors"] >= 1      # tarayıcı ihlali bildirdi
    if browser.browser_type.name == "chromium":
        # Rapor istekleri diğer motorlarda Playwright'a görünmeyebilir.
        assert r["csp_reports"] >= 1  # ve /csp-rapor ucuna raporladı
    assert r["deface_position"] != "fixed"  # inline style da engellendi


def test_nh3_alone_removes_payloads(browser, base_url):
    """CSP KAPALI: payload'lar sunucuda silindiği için çalışacak bir şey yok."""
    r = visit(browser, f"{base_url}/demo/film/1/sadece-nh3")
    assert r["onerror_in_dom"] == 0
    assert r["alerts"] == []
    assert r["deface_position"] != "fixed"


def test_safe_mode_and_normal_page(browser, base_url):
    for path in ("/demo/film/1/guvenli", "/film/1"):
        r = visit(browser, base_url + path)
        assert r["onerror_in_dom"] == 0, path
        assert r["alerts"] == [], path
        assert r["deface_position"] != "fixed", path


@pytest.mark.parametrize("path,redirected", [
    ("/demo/film/2/zafiyetli", True),
    ("/demo/film/2/sadece-csp", True),    # CSP'nin sınırı: yönlendirmeyi engellemez
    ("/demo/film/2/sadece-nh3", False),
    ("/demo/film/2/guvenli", False),
    ("/film/2", False),
])
def test_meta_refresh_needs_sanitizer(browser, base_url, path, redirected):
    """JavaScript'siz yönlendirme CSP'yi geçer; onu durduran katman nh3'tür."""
    page = browser.new_page()
    page.goto(base_url + path)
    page.wait_for_timeout(WAIT_MS)
    assert page.url.endswith("/demo/yonlendirildi") is redirected, page.url
    page.close()


@pytest.mark.parametrize("q", [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    '" autofocus onfocus="alert(1)',
])
def test_reflected_search_does_not_execute(browser, base_url, q):
    """R2: arama terimi iki bağlamda (metin ve value niteliği) basılır.
    CSP kapatılarak denenir; koruyan tek katman çıktı kodlaması olsun."""
    page = browser.new_context(bypass_csp=True).new_page()
    alerts = []
    page.on("dialog", lambda d: (alerts.append(d.message), d.dismiss()))
    page.goto(f"{base_url}/ara?{urlencode({'q': q})}")
    page.wait_for_timeout(WAIT_MS)
    assert alerts == []
    # Terim kutuya aynen döndü: kodlama veriyi bozmadan zararsız gösterdi.
    assert page.locator(".search-form input[name=q]").input_value() == q
    page.context.close()


def test_print_summary(browser, base_url, capsys):
    """Rapor için özet tablo (pytest -s ile görünür)."""
    rows = []
    for mode in MODES:
        r = visit(browser, f"{base_url}/demo/film/1/{mode}")
        rows.append((mode, len(r["alerts"]), r["csp_errors"], r["csp_reports"],
                     r["onerror_in_dom"], r["deface_position"]))
    with capsys.disabled():
        print(f"\n[{browser.browser_type.name} {browser.version}]")
        print("mod          alert  csp_ihlal  csp_rapor  img[onerror]  tahrifat")
        for row in rows:
            print("{:<12} {:>5}  {:>9}  {:>9}  {:>12}  {}".format(*row))
