"""Yorum HTML'ini temizleyen (sanitize eden) modül.

GÜVENLİK YAKLAŞIMI: Beyaz liste (allowlist).
  Kara liste ("<script> yasak, onerror yasak...") her zaman eksik kalır;
  saldırganlar yeni etiket/nitelik/kodlama hileleri bulur. Bunun yerine
  SADECE izin verdiğimiz şeyler geçer, geri kalan her şey silinir.

Neden nh3?
  nh3, Rust ile yazılmış "ammonia" kütüphanesinin Python bağlantısıdır.
  HTML'i tarayıcıların kullandığı HTML5 ayrıştırma algoritmasıyla (html5ever)
  ayrıştırır. Regex ile HTML temizlemek güvensizdir; tarayıcı ile
  temizleyicinin HTML'i farklı yorumlaması mutation XSS (mXSS) açıklarına
  yol açar. Eski standart olan "bleach" kütüphanesi de artık geliştirilmiyor.
"""
import nh3

# Yorumlarda izin verilen etiketler: sadece metin biçimlendirme.
# img, iframe, svg, style, form, input vb. YOK.
ALLOWED_TAGS = {"b", "strong", "i", "em", "u", "p", "br", "ul", "ol", "li", "a", "blockquote"}

# İzin verilen nitelikler: sadece <a> için href ve title.
# on* olay nitelikleri (onclick, onerror...) ve style hiçbir etikette yok.
ALLOWED_ATTRIBUTES = {"a": {"href", "title"}}

# Linklerde sadece bu şemalar geçer. javascript:, data:, vbscript: silinir.
# (nh3, "JaVaScRiPt:" veya "&#106;avascript:" gibi kodlanmış hileleri de
# önce çözüp sonra kontrol eder.)
ALLOWED_URL_SCHEMES = {"http", "https"}

# Kullanıcı linklerine otomatik eklenir:
#  noopener/noreferrer -> açılan sayfa window.opener ile sitemize erişemez
#  nofollow            -> spam linklere arama motoru değeri verilmez
LINK_REL = "noopener noreferrer nofollow"


def sanitize_comment(raw_html: str) -> str:
    """Kullanıcı yorumunu güvenli HTML'e çevirir."""
    return nh3.clean(
        raw_html,
        tags=ALLOWED_TAGS,
        attributes=ALLOWED_ATTRIBUTES,
        url_schemes=ALLOWED_URL_SCHEMES,
        link_rel=LINK_REL,
        # <script> ve <style> etiketlerinin İÇERİĞİ de silinir
        # (sadece etiketi silmek "alert(1)" metnini ortada bırakırdı).
        clean_content_tags={"script", "style"},
        # HTML yorumları (<!-- -->) silinir; bazı ayrıştırıcı hilelerinde kullanılır.
        strip_comments=True,
    )


def plain_text(raw_html: str) -> str:
    """Tüm etiketleri atılmış metin (yorumun gerçekten boş olup olmadığını anlamak için)."""
    return nh3.clean(raw_html, tags=set(), clean_content_tags={"script", "style"}).strip()
