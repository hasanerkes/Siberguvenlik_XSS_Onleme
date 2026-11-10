"""Aşama 2: nh3 sanitizer testleri.

Bilinen XSS saldırı kalıpları (OWASP XSS Filter Evasion Cheat Sheet ve
PortSwigger XSS cheat sheet'ten seçilmiş örnekler) temizleyiciden geçirilir.
Çıktı bir HTML ayrıştırıcıyla incelenir; metin araması yerine yapısal kontrol
yapılır (ör. "onerror" kelimesi metin olarak kalabilir, ama NİTELİK olarak
kalmamalıdır).
"""
from html.parser import HTMLParser

import pytest

from app.models import Comment
from app.sanitizer import ALLOWED_ATTRIBUTES, ALLOWED_TAGS, sanitize_comment

from .conftest import login, register

XSS_PAYLOADS = [
    # Klasik script
    "<script>alert(1)</script>",
    "<ScRiPt>alert(1)</sCrIpT>",
    "<script src=//evil.example/x.js></script>",
    "<<script>script>alert(1)<</script>/script>",
    # Olay nitelikleri (event handler)
    "<img src=x onerror=alert(1)>",
    '<img src="x" onerror="alert(1)"',  # kapanmamış etiket
    "<svg onload=alert(1)>",
    "<body onload=alert(1)>",
    "<b onmouseover=alert(1)>üzerine gel</b>",
    '<a href="https://ornek.com" onclick="alert(1)">link</a>',
    "<details open ontoggle=alert(1)>",
    "<input autofocus onfocus=alert(1)>",
    "<video><source onerror=alert(1)></video>",
    # Tehlikeli URL şemaları
    '<a href="javascript:alert(1)">tıkla</a>',
    '<a href="JaVaScRiPt:alert(1)">tıkla</a>',
    '<a href=" javascript:alert(1)">tıkla</a>',
    '<a href="jav&#x09;ascript:alert(1)">tıkla</a>',
    '<a href="&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;:alert(1)">tıkla</a>',
    '<a href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==">tıkla</a>',
    '<a href="vbscript:msgbox(1)">tıkla</a>',
    # Gömülü içerik / sayfa ele geçirme
    '<iframe src="javascript:alert(1)"></iframe>',
    '<iframe srcdoc="<script>alert(1)</script>"></iframe>',
    '<object data="javascript:alert(1)"></object>',
    '<embed src="javascript:alert(1)">',
    '<form action="javascript:alert(1)"><button>gönder</button></form>',
    '<meta http-equiv="refresh" content="0;url=javascript:alert(1)">',
    '<base href="javascript:alert(1)//">',
    '<link rel="stylesheet" href="javascript:alert(1)">',
    # CSS tabanlı
    '<p style="background:url(javascript:alert(1))">x</p>',
    "<style>@import 'javascript:alert(1)';</style>",
    # SVG / MathML ve mutation XSS (mXSS) denemeleri
    "<svg><script>alert(1)</script></svg>",
    '<svg><a xlink:href="javascript:alert(1)"><text>x</text></a></svg>',
    "<math><mtext><table><mglyph><style><img src=x onerror=alert(1)>",
    '<noscript><p title="</noscript><img src=x onerror=alert(1)>">',
    "<!--<img src=x onerror=alert(1)>-->",
    '<template><img src=x onerror=alert(1)></template>',
]


class _Collector(HTMLParser):
    """Çıktıdaki tüm etiketleri ve nitelikleri toplar."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []  # (etiket, {nitelik: değer})

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    handle_startendtag = handle_starttag


def _parse(html):
    p = _Collector()
    p.feed(html)
    p.close()
    return p.tags


def assert_safe(html):
    for tag, attrs in _parse(html):
        assert tag in ALLOWED_TAGS, f"izinsiz etiket: <{tag}> -> {html!r}"
        for name, value in attrs.items():
            assert not name.startswith("on"), f"olay niteliği kaldı: {name} -> {html!r}"
            allowed = ALLOWED_ATTRIBUTES.get(tag, set()) | {"rel"}
            assert name in allowed, f"izinsiz nitelik: {tag}[{name}] -> {html!r}"
            if name == "href":
                assert value.strip().lower().startswith(("http://", "https://")), (
                    f"tehlikeli URL: {value!r} -> {html!r}"
                )


@pytest.mark.parametrize("payload", XSS_PAYLOADS)
def test_payload_is_neutralized(payload):
    assert_safe(sanitize_comment(payload))


@pytest.mark.parametrize("payload", XSS_PAYLOADS)
def test_sanitize_is_idempotent(payload):
    # Temizlenmiş çıktıyı tekrar temizlemek bir şey değiştirmemeli.
    # Değiştiriyorsa ayrıştırma belirsizliği (mXSS riski) var demektir.
    once = sanitize_comment(payload)
    assert sanitize_comment(once) == once


def test_script_content_removed():
    # Sadece etiket değil, içerik de silinmeli
    assert "alert" not in sanitize_comment("<script>alert(1)</script>")


# --- İzin verilen biçimlendirme korunmalı (kullanılabilirlik) --------------

def test_allowed_formatting_kept():
    html = sanitize_comment(
        "<p><b>Harika</b> bir <i>film</i>, <em>kesinlikle</em> <u>izleyin</u>.</p>"
        "<ul><li>Oyunculuk</li><li>Müzik</li></ul>"
    )
    for tag in ("<p>", "<b>", "<i>", "<em>", "<u>", "<ul>", "<li>"):
        assert tag in html


def test_safe_link_kept_with_rel():
    html = sanitize_comment('<a href="https://www.imdb.com/">IMDb</a>')
    assert 'href="https://www.imdb.com/"' in html
    assert 'rel="noopener noreferrer nofollow"' in html


def test_user_supplied_rel_and_target_overridden():
    # Kullanıcı kendi rel/target değerini koyamaz (reverse tabnabbing önlemi)
    html = sanitize_comment('<a href="https://ornek.com" rel="opener" target="_blank">x</a>')
    assert 'rel="noopener noreferrer nofollow"' in html
    assert "target" not in html
    assert 'rel="opener"' not in html


def test_plain_text_special_chars_escaped():
    # Etiket olmayan < > & karakterleri metin olarak kalır, HTML'e dönüşmez
    html = sanitize_comment("5 < 10 & 10 > 5")
    assert html == "5 &lt; 10 &amp; 10 &gt; 5"


# --- Uçtan uca: veritabanı ve sayfa -------------------------------------

def test_stored_and_rendered_comment_is_safe(app, client):
    register(client)
    login(client)
    payload = '<b>Süper</b> <img src=x onerror=alert(1)><a href="javascript:alert(1)">tıkla</a>'
    page = client.post(
        "/film/1/yorum", data={"body": payload}, follow_redirects=True
    ).get_data(as_text=True)

    with app.app_context():
        c = Comment.query.one()
        assert c.body == payload            # ham metin olduğu gibi saklandı
        assert_safe(c.body_html)            # gösterilecek HTML temiz
        assert "<b>Süper</b>" in c.body_html

    assert "<b>Süper</b>" in page
    assert "onerror" not in page
    assert "javascript:" not in page


# --- Kod denetimi: |safe sadece temizlenmiş alanda kullanılmalı ------------

def test_safe_filter_only_on_sanitized_field():
    import re
    from pathlib import Path

    templates = Path(__file__).resolve().parent.parent / "app" / "templates"
    uses = []
    for f in sorted(templates.rglob("*.html")):
        # Jinja yorumları ({# ... #}) hariç tutulur
        text = re.sub(r"\{#.*?#\}", "", f.read_text(encoding="utf-8"), flags=re.S)
        name = f.relative_to(templates).as_posix()
        uses += [(name, m) for m in re.findall(r"\{\{[^}]*\|\s*safe[^}]*\}\}", text)]
    assert uses == [
        # Demo: nh3 açık modlar
        ("demo/film.html", "{{ c.body_html|safe }}"),
        # Demo: KASITLI zafiyet. Sadece XSS_DEMO=1 ve localhost ile erişilebilir.
        ("demo/film.html", "{{ c.body|safe }}"),
        # Sitenin normal sayfası: sadece temizlenmiş alan
        ("movie_detail.html", "{{ c.body_html|safe }}"),
    ]
