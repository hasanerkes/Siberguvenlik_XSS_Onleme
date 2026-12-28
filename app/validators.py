"""Girdi doğrulama (input validation).

GÜVENLİK: Kullanıcıdan gelen her değer sunucuda, kullanılmadan önce burada
denetlenir. Formlardaki maxlength/pattern yalnızca kolaylıktır; saldırgan
formu atlayıp isteği doğrudan gönderebilir.

Girdi doğrulama XSS'i tek başına ÖNLEMEZ (yorumda < karakteri meşrudur).
Görevi, beklenmeyen veriyi erken reddetmek ve sonraki katmanların (nh3,
autoescape, CSP) işini küçültmektir.
"""
import html
import re
import unicodedata

from .sanitizer import plain_text

MAX_COMMENT_LEN = 1000
MAX_SEARCH_LEN = 100

# İzin listesi: sadece harf, rakam ve alt çizgi; HTML/JS karakterleri geçemez.
USERNAME_RE = re.compile(r"[A-Za-z0-9_]{3,30}")

# Metnin görünen sırasını değiştiren Unicode karakterleri. "Trojan Source"
# türü aldatmacalarda kullanılır: ekranda görünen ile gerçek metin farklı olur.
_BIDI_CONTROLS = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")

# Unicode'da "harf" sayılan ama ekranda boş görünen karakterler.
_BLANK_LETTERS = set("\u115f\u1160\u2800\u3164\uffa0")


def clean_text(value):
    """Metni standart biçime (NFC) getirir, kontrol karakterlerini atar."""
    value = unicodedata.normalize("NFC", value).replace("\r\n", "\n").replace("\r", "\n")
    return "".join(
        ch for ch in value
        if ch in "\n\t" or (unicodedata.category(ch) != "Cc" and ch not in _BIDI_CONTROLS)
    )


def has_visible_text(raw_html):
    """Etiketler atıldıktan sonra okunabilir bir şey kalıyor mu?"""
    text = html.unescape(plain_text(raw_html))
    return any(
        unicodedata.category(ch)[0] not in "CZ" and ch not in _BLANK_LETTERS for ch in text
    )


def valid_username(username):
    # fullmatch: "^...$" kalıbı sondaki satır sonunu kaçırırdı.
    return USERNAME_RE.fullmatch(username) is not None


def check_comment(raw):
    """(temizlenmiş metin, hata mesajı veya None) döndürür."""
    body = clean_text(raw).strip()
    if len(body) > MAX_COMMENT_LEN:
        return body, f"Yorum en fazla {MAX_COMMENT_LEN} karakter olabilir."
    # Sadece "<script>...</script>" veya görünmez karakter içeren yorum boş sayılır.
    if not has_visible_text(body):
        return body, "Yorum boş olamaz."
    return body, None


def clean_search(raw):
    return clean_text(raw).strip()[:MAX_SEARCH_LEN]
