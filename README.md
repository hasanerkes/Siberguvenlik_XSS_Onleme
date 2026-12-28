# Film İnceleme Web Sitesi: Kullanıcı Yorumlarında XSS Önleme

Sibergüvenlik dersi takım projesi. Kullanıcıların film yorumu yazabildiği küçük bir Flask uygulaması üzerinde **Cross-Site Scripting (XSS)** saldırılarına karşı katmanlı savunma gösterilir.

Uygulama varsayılan haliyle güvenlidir. Sunumda saldırıyı canlı göstermek için ayrıca, sadece yerel makinede ve bir bayrakla açılan **demo modu** vardır.

## İçindekiler

- [Özellikler](#özellikler)
- [Kurulum](#kurulum)
- [Çalıştırma](#çalıştırma)
- [Demo modu](#demo-modu)
- [Testler](#testler)
- [Savunma katmanları](#savunma-katmanları)
- [Kimlik doğrulama ve oturum güvenliği](#kimlik-doğrulama-ve-oturum-güvenliği)
- [Proje yapısı](#proje-yapısı)
- [Bilinen sınırlar](#bilinen-sınırlar)

## Özellikler

- Film listesi (21 örnek film, afişleriyle), film detay sayfası ve yorumlar
- Yorum ekleme (giriş gerekli), sınırlı HTML biçimlendirme desteği
- Kullanıcı kaydı ve girişi (şifreler scrypt ile hash'lenir, kaba kuvvet koruması, şifre politikası)
- Hesap sayfası: şifre değiştirme, açık oturum sayısı, tüm cihazlardan çıkış
- Film adına göre arama

**Teknolojiler:** Python 3, Flask, Jinja2, SQLite (Flask-SQLAlchemy), nh3, Flask-WTF (CSRF), pytest

## Kurulum

Python 3.11 veya üstü gerekir (Python 3.13 ile test edildi).

**Windows (PowerShell):**

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

**Linux / macOS:**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

## Çalıştırma

```powershell
.venv\Scripts\python run.py
```

Tarayıcıda http://127.0.0.1:5000 adresini açın. Veritabanı ilk çalıştırmada `instance/filmler.db` olarak oluşturulur ve örnek filmler eklenir.

| Ortam değişkeni | Varsayılan | Açıklama |
|---|---|---|
| `SECRET_KEY` | her başlatmada rastgele | Oturum imzalama anahtarı. Ayarlanmazsa sunucu yeniden başlayınca oturumlar düşer. |
| `SESSION_COOKIE_SECURE` | kapalı | `1` ise oturum çerezi sadece HTTPS üzerinden gönderilir. Yayında mutlaka açın. |
| `FLASK_DEBUG` | kapalı | `1` ise Flask debug modu açılır. Sadece geliştirmede kullanın. |
| `XSS_DEMO` | kapalı | `1` ise demo sayfaları açılır (aşağıya bakın). |

> **Not:** Önceki sürümün `instance/filmler.db` dosyası çalışmaya devam eder; oturum tablosu ilk başlatmada eklenir. Şifre sınırı 15 karaktere çıktı, ama eski hesaplar mevcut şifreleriyle giriş yapabilir.

## Demo modu

> **Uyarı:** Demo modu **bilerek zafiyetli** sayfalar içerir. Sadece sunum için, kendi bilgisayarınızda açın. Reverse proxy arkasında veya ortak bir sunucuda asla açmayın.

```powershell
$env:XSS_DEMO="1"; .venv\Scripts\python run.py
```

```bash
XSS_DEMO=1 .venv/bin/python run.py
```

Saldırı yorumlarını tek tek yazmak yerine, sunucuyu başlatmadan önce hazır veriyi yükleyebilirsiniz (`demo_saldirgan` hesabı, Esaretin Bedeli sayfasında 7 saldırı ve 1 masum yorum, Baba sayfasında yönlendirme saldırısı):

```powershell
.venv\Scripts\python demo_hazirla.py
```

Sonra http://127.0.0.1:5000/demo/ adresini açın. Aynı yorumlar dört farklı modda gösterilir:

|  | CSP kapalı | CSP açık |
|---|---|---|
| **nh3 kapalı** | `zafiyetli`: payload çalışır | `sadece-csp`: tarayıcı engeller |
| **nh3 açık** | `sadece-nh3`: sunucu temizler | `guvenli`: sitenin normal hali |

**CSP'nin sınırı:** `/demo/film/2/sadece-csp` sayfasında yorumdaki `<meta http-equiv="refresh">` etiketi, CSP açık olduğu halde ziyaretçiyi başka bir sayfaya götürür. Aynı yorum nh3 açıkken zararsızdır. İki katmanın birlikte kullanılmasının nedeni budur.

Demo modunun kilitleri:

1. Varsayılan kapalı; bayrak yokken `/demo` adresleri uygulamada hiç yoktur (404).
2. Sadece `127.0.0.1` ve `::1` adreslerinden gelen isteklere cevap verir.
3. Saldırı girdisi URL'den alınmaz; sadece veritabanındaki yorumlar gösterilir. Yorum eklemek giriş ve CSRF token gerektirir.

Adım adım sunum senaryosu için: [docs/SUNUM_NOTLARI.md](docs/SUNUM_NOTLARI.md)

## Testler

```powershell
.venv\Scripts\python -m pytest -q
```

Toplam 367 test:

| Dosya | Test | Kapsam |
|---|---|---|
| `tests/test_app.py` | 20 | Sayfalar, kayıt/giriş, şifre hash'i, yorum doğrulama, autoescape, çerez bayrakları, CSRF |
| `tests/test_sanitizer.py` | 79 | 36 bilinen XSS payload'ı, idempotency (mXSS göstergesi), izin verilen biçimlendirme, uçtan uca, `\|safe` denetimi |
| `tests/test_security_headers.py` | 18 | CSP ve diğer başlıklar, HSTS, CSP rapor ucu, log injection, şablonlarda inline kod ve çıktı bağlamı denetimi |
| `tests/test_demo.py` | 22 | Demo kilitleri, dört modun davranışı, CSP'nin diğer sayfalara sızmaması, demo verisi |
| `tests/test_browser_csp.py` | 13 | **Gerçek tarayıcı testi:** demo modlarında açılan alert sayısı, CSP ihlali ve CSP raporu; CSP'nin engelleyemediği yönlendirme; arama kutusunda yansıyan XSS. Zafiyetli modda payload'ların çalıştığı (kontrol grubu), diğer modlarda çalışmadığı doğrulanır |
| `tests/test_auth_security.py` | 28 | Şifre politikası, hesap kilitleme, IP sınırı, timing koruması, kayıt/yorum/CSP rapor sınırları, oturum süresi, önbellek |
| `tests/test_hesap_ve_arayuz.py` | 120 | Şifre sınır değerleri, istek sınırlayıcının iç davranışı (eşzamanlılık, kayan pencere, kilidin süresi), giriş/kayıt kenar durumları, session fixation, her filmin afişi ve sayfası, film başlığında kaçış, önbellek başlıkları |

Tarayıcı testleri için `pip install -r requirements-dev.txt` gerekir (bilgisayardaki Google Chrome kullanılır). Playwright kurulu değilse bu testler atlanır.

Aynı testleri Firefox ve Safari motoruyla (WebKit) çalıştırmak için:

```powershell
.venv\Scripts\python -m playwright install firefox webkit
$env:XSS_TARAYICILAR="chromium,firefox,webkit"; .venv\Scripts\python -m pytest tests/test_browser_csp.py -s
```

Bazı testler kod denetimi yapar: şablonlara yeni bir `|safe`, inline `<script>`, `style=`, `onclick=` ya da tırnaksız nitelik içinde bir değişken eklenirse test kırılır.

## Savunma katmanları

XSS'e karşı tek bir önleme güvenilmez; her katman bir öncekinin hata yapabileceğini varsayar (**derinlemesine savunma**).

| # | Katman | Nerede | Ne yapar |
|---|---|---|---|
| 1 | **Girdi doğrulama** | `app/validators.py` | Kullanıcı adında izin listesi, uzunluk sınırları, Unicode normalleştirme (NFC), kontrol ve yön değiştirme karakterlerini silme, görünür metni olmayan yorumu reddetme |
| 2 | **Bağlama uygun çıktı kodlama** | Jinja2 autoescape, şablonlar | HTML metninde ve tırnaklı niteliklerde `< > & " '` karakterleri HTML varlığına çevrilir. URL nitelikleri sadece `url_for` ile üretilir. Kullanıcı verisi `<script>`, CSS ve tırnaksız nitelik bağlamına hiç konmaz |
| 3 | **HTML temizleme** | `app/sanitizer.py` | nh3 ile beyaz liste: sadece biçimlendirme etiketleri, sadece `http/https` linkler, `on*` ve `style` nitelikleri silinir |
| 4 | **Content Security Policy** | `app/security_headers.py` | Tarayıcı satır içi script'i, `eval`'i ve dış kaynakları çalıştırmaz. Sayfa yönlendirmesini engellemez; bu yüzden tek başına yetmez |
| 5 | **Etki azaltma** | `app/sessions.py`, `app/__init__.py`, başlıklar | Sunucuda iptal edilebilen oturum, HttpOnly ve SameSite çerez, CSRF token, Permissions-Policy, clickjacking koruması, Trusted Types |
| 6 | **Kötüye kullanım koruması** | `app/rate_limit.py`, `app/routes.py` | Yorum spam sınırı, CSP rapor ucu sınırı (otomatik payload denemelerini yavaşlatır) |

Önemli tasarım kararları:

- **`|safe` sadece tek yerde:** normal sitede yalnızca nh3 ile temizlenmiş `body_html` alanında kullanılır. Testler bunu denetler.
- **Temizlik kayıt anında:** veritabanındaki gösterilecek HTML her zaman temizdir. Ham girdi de saklanır, böylece izin listesi değişirse yorumlar yeniden temizlenebilir; ham alan hiçbir zaman `|safe` ile basılmaz.
- **nh3, regex değil:** nh3 HTML'i tarayıcıların kullandığı HTML5 algoritmasıyla ayrıştırır. Regex tabanlı temizleyiciler ve tarayıcıyla farklı ayrıştırma mutation XSS (mXSS) açıklarına yol açar. Eski standart `bleach` artık geliştirilmiyor.
- **Sayfalarda inline JavaScript yok:** bu sayede CSP `'unsafe-inline'` olmadan uygulanabiliyor.
- **`X-XSS-Protection: 0`:** eski tarayıcıların XSS filtresi kaldırıldı ve kendisi bilgi sızdırma açıklarına yol açıyordu. OWASP önerisi kapatıp CSP kullanmaktır.

## Kimlik doğrulama ve oturum güvenliği

| Önlem | Nerede | Açıklama |
|---|---|---|
| **Şifre hash'leme** | `app/models.py` | scrypt + rastgele tuz (Werkzeug). Düz metin asla saklanmaz; doğrulama sabit zamanlıdır. |
| **Şifre politikası** | `app/password_policy.py` | En az 15, en fazla 128 karakter (üst sınır hash DoS'una karşı). Yaygın şifreler, kullanıcı adını içerenler, tekrar eden kalıplar ve 4'ten az farklı karakterli şifreler reddedilir. 15 karakter sınırı ve "büyük harf + sembol" zorunluluğunun olmaması NIST SP 800-63B-4'e dayanır. |
| **Hesap kilitleme** | `app/routes.py` | Bir hesaba 15 dakikada 5 hatalı denemeden sonra hesap 15 dakika kilitlenir (doğru şifre de reddedilir). |
| **IP sınırı** | `app/routes.py` | Bir IP'den 15 dakikada 20 hatalı giriş; tek makineden çok hesaba deneme (password spraying) engellenir. Kayıt: IP başına saatte 5. |
| **Kullanıcı adı tahminine karşı** | `app/routes.py` | "Kullanıcı yok" ve "şifre yanlış" aynı mesajı verir; kullanıcı yoksa da sahte bir hash doğrulanır, böylece yanıt süresi farkı (timing attack) oluşmaz. Kilit mesajı da kullanıcının varlığını ele vermez. |
| **Büyük/küçük harf duyarsız kullanıcı adı** | `app/routes.py` | `ali` varken `Ali` kaydedilemez (taklit hesaplara karşı). |
| **Oturum iptali** | `app/sessions.py` | Çerezde rastgele bir anahtar (256 bit), veritabanında onun SHA-256 özeti tutulur. Çıkışta kayıt silinir; çerezin önceden kopyalanmış hali de çalışmaz. |
| **Oturum süresi** | `app/sessions.py` | Girişten 2 saat sonra biter ve kullanım süreyi uzatmaz (mutlak süre). |
| **Oturum yenileme** | `app/sessions.py` | Girişte yeni anahtar üretilir (session fixation önlemi). Şifre değişince diğer cihazlardaki oturumlar kapanır. |
| **Çerez** | `app/__init__.py` | HttpOnly, SameSite=Lax; `SESSION_COOKIE_SECURE=1` ile sadece HTTPS. |
| **Önbellek** | `app/security_headers.py` | Dinamik sayfalar `Cache-Control: no-store`; çıkıştan sonra "geri" tuşuyla görüntülenemez. |
| **Güvenlik logları** | `app/routes.py` | Hatalı ve engellenen girişler kullanıcı adı ve IP ile loglanır (`%r` ile; log injection yok). |

## Proje yapısı

```
app/
  __init__.py          Uygulama fabrikası, yapılandırma, çerez ayarları
  models.py            User, LoginSession, Movie, Comment
  routes.py            Sayfalar ve form işlemleri
  validators.py        Girdi doğrulama
  sanitizer.py         nh3 temizleyici (izin listesi)
  sessions.py          Sunucu taraflı oturum kayıtları
  password_policy.py   Şifre politikası
  rate_limit.py        İstek sınırlama / kaba kuvvet koruması
  security_headers.py  CSP ve HTTP güvenlik başlıkları
  errors.py            Hata sayfaları
  demo.py              Sunum demosu (varsayılan kapalı)
  seed.py              Örnek filmler
  templates/           Jinja2 şablonları (demo/ alt klasörü dahil)
  static/style.css
tests/                 pytest testleri
docs/SUNUM_NOTLARI.md  Sunum akışı ve olası sorular
demo_hazirla.py        Demo verisini yükler
run.py                 Başlatma betiği
requirements.txt       Sabitlenmiş bağımlılıklar
```

## Bilinen sınırlar

Bu bir ders projesidir; odak XSS'tir. Gerçek bir yayına çıkmadan önce şunlar da ele alınmalıdır:

- **İstek sayaçları bellekte:** rate limiting sayaçları sunucu yeniden başlayınca sıfırlanır ve birden fazla worker arasında paylaşılmaz. Yayında Redis gibi ortak bir depo gerekir. Reverse proxy arkasında `ProxyFix` ile gerçek istemci IP'si ayarlanmalıdır.
- **Hesap kilitleme kötüye kullanılabilir:** saldırgan bilerek hatalı şifre girerek bir hesabı 15 dakika kilitleyebilir. Kilit kısa tutularak etkisi sınırlandı; gerçek sistemde CAPTCHA veya e-posta doğrulaması eklenebilir.
- **İki faktörlü doğrulama (2FA) ve şifre sıfırlama yok.**
- **HTTPS yok:** yerelde HTTP ile çalışır. Yayında HTTPS ve `SESSION_COOKIE_SECURE=True` gerekir; HSTS başlığı HTTPS'te otomatik eklenir.
- **CSP raporlama:** `report-uri` kullanıldı (yaygın destek). Yeni standart `report-to` henüz eklenmedi. Rapor ucu IP başına dakikada 30 raporla sınırlıdır.
- **DOM tabanlı XSS:** uygulamada istemci tarafı JavaScript olmadığı için bu türe açık bir yüzey yok. İleride JS eklenirse kullanıcı verisi `innerHTML` yerine `textContent` ile yazılmalıdır.
- **Geliştirme sunucusu:** `run.py` Flask'ın geliştirme sunucusunu kullanır; yayında gunicorn/waitress gibi bir WSGI sunucusu gerekir.
- **Tarayıcı testleri şimdiye kadar sadece Chrome ile çalıştırıldı.** Firefox ve WebKit için test hazır (yukarıdaki komut), sonucu henüz alınmadı.
- **Yorumlardaki linkler:** http/https linklerine izin verilir; bir kullanıcı zararlı bir siteye link verebilir. `rel="noopener noreferrer nofollow"` bunu engellemez, sadece etkisini azaltır.
