"""HTTP güvenlik başlıkları ve Content Security Policy (CSP).

GÜVENLİK: Derinlemesine savunma (defense in depth).
  1. katman: Jinja2 autoescape (çıktı kaçışı)
  2. katman: nh3 sanitizer (yorum HTML'i temizliği)
  3. katman: CSP (bu dosya)
  İlk iki katmanda bir hata olsa ve sayfaya <script> ya da onerror=...
  sızsa bile, CSP tarayıcıya "bu sitenin kendi dosyaları dışındaki ve
  satır içi (inline) hiçbir script'i çalıştırma" der.

  CSP'nin SINIRI: betikleri ve kaynak yüklemeyi denetler, sayfanın başka bir
  adrese yönlendirilmesini engellemez. Yorumdaki <meta http-equiv="refresh">
  etiketi CSP açıkken de çalışır; onu silen katman nh3'tür
  (tests/test_browser_csp.py bunu gerçek tarayıcıda gösterir).
"""
from flask import current_app, g, request

# Her yönerge (directive) ayrı satırda; sunumda tek tek anlatılabilir.
CSP_DIRECTIVES = {
    # Varsayılan: hiçbir kaynağa izin yok. Gerekenleri aşağıda tek tek açıyoruz.
    "default-src": "'none'",
    # Sadece kendi sunucumuzdaki .js dosyaları. 'unsafe-inline' YOK:
    # <script>...</script>, onerror="..." ve javascript: linkleri çalışmaz.
    # 'unsafe-eval' YOK: eval(), new Function() engellenir.
    "script-src": "'self'",
    # Sadece kendi .css dosyamız; style="" nitelikleri ve <style> engellenir
    # (CSS ile veri sızdırma saldırılarına karşı).
    "style-src": "'self'",
    # Resimler sadece kendi sunucumuzdan. Saldırgan <img src="https://kotu.site/?c=...">
    # ile veri sızdıramaz.
    "img-src": "'self'",
    "font-src": "'self'",
    # fetch/XMLHttpRequest sadece kendi sunucumuza yapılabilir.
    "connect-src": "'self'",
    # Formlar sadece kendi sunucumuza gönderilebilir (sahte giriş formu enjeksiyonuna karşı).
    "form-action": "'self'",
    # <base href="..."> ile göreli linklerin yönünü değiştirme saldırısına karşı.
    "base-uri": "'none'",
    # <object>, <embed> (Flash vb. eklentiler) tamamen kapalı.
    "object-src": "'none'",
    # Sitemiz başka bir sitenin <iframe>'i içine konamaz (clickjacking önlemi).
    "frame-ancestors": "'none'",
    # Trusted Types: DOM tabanlı XSS'e karşı. innerHTML, document.write gibi
    # tehlikeli DOM fonksiyonlarına düz metin verilmesi tarayıcı tarafından
    # engellenir. Sitede JavaScript olmadığı için hiçbir şeyi bozmaz; ileride
    # JS eklenirse güvensiz kullanım baştan reddedilir.
    "require-trusted-types-for": "'script'",
    "trusted-types": "'none'",
    # İhlaller tarayıcı tarafından bu adrese raporlanır (izleme/tespit için).
    "report-uri": "/csp-rapor",
}


def build_csp(directives=CSP_DIRECTIVES):
    return "; ".join(f"{k} {v}" for k, v in directives.items())


SECURITY_HEADERS = {
    "Content-Security-Policy": build_csp(),
    # Tarayıcı, dosya türünü tahmin etmeye çalışmaz (MIME sniffing).
    # Örn. metin dosyası olarak gelen içerik script gibi çalıştırılamaz.
    "X-Content-Type-Options": "nosniff",
    # frame-ancestors'u desteklemeyen eski tarayıcılar için clickjacking önlemi.
    "X-Frame-Options": "DENY",
    # Başka sitelere sadece alan adımız gider, tam URL (ör. arama terimi) gitmez.
    "Referrer-Policy": "strict-origin-when-cross-origin",
    # Kullanmadığımız tarayıcı özellikleri kapalı; XSS olsa bile kamera,
    # mikrofon, konum istenemez.
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    # Başka sitelerin açtığı pencerelerle window.opener bağlantısı kesilir.
    "Cross-Origin-Opener-Policy": "same-origin",
    # Kaynaklarımız (afişler, CSS) başka sitelerin sayfalarına gömülemez;
    # Spectre tarzı yan kanal sızıntılarına karşı da koruma sağlar.
    "Cross-Origin-Resource-Policy": "same-origin",
    # Eski tarayıcıların "XSS Auditor" filtresi BİLEREK kapatılır (0).
    # Bu filtre artık kaldırıldı ve kendisi bilgi sızdırma açıklarına yol
    # açıyordu; OWASP önerisi kapatmak ve onun yerine CSP kullanmaktır.
    "X-XSS-Protection": "0",
}


def init_security_headers(app):
    @app.after_request
    def set_security_headers(response):
        for name, value in SECURITY_HEADERS.items():
            # CSP sadece demo modundaki "CSP kapalı" sayfalarda atlanır
            # (g.csp_disabled yalnızca app/demo.py tarafından ayarlanır).
            if name == "Content-Security-Policy" and g.get("csp_disabled"):
                continue
            response.headers.setdefault(name, value)
        # GÜVENLİK: Dinamik sayfalar (oturum bilgisi, kullanıcı adı, CSRF token
        # içerir) tarayıcı veya ara sunucu önbelleğine yazılmaz. Ortak bir
        # bilgisayarda çıkış yaptıktan sonra "geri" tuşuyla görüntülenemez.
        # Statik dosyalar (CSS, afişler) önbelleğe alınabilir.
        if request.endpoint != "static":
            response.headers.setdefault("Cache-Control", "no-store")
        # HSTS sadece HTTPS üzerinden anlamlı; yerel HTTP'de gönderilmez.
        if request.is_secure:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response


def log_csp_report():
    """Tarayıcının gönderdiği CSP ihlal raporunu loglar."""
    # Rapor içeriği saldırgan kontrolünde olabilir: sadece loglanır,
    # asla HTML'e basılmaz; boyut kısıtlanır. %r ile yazılır, böylece
    # içerideki satır sonları log'a sahte satır ekleyemez (log injection).
    data = request.get_data(as_text=True)[:2000]
    current_app.logger.warning("CSP ihlali: %r", data)
