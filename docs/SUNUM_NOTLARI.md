# Sunum Notları: Film Yorumlarında XSS Önleme

Takım içi kullanım için. Önerilen süre: 15-20 dakika sunum, 5-10 dakika soru-cevap.

## Sunumdan önce kontrol listesi

- [ ] `.venv` kurulu, `python -m pytest -q` çalışıyor ve 166 test geçiyor
- [ ] Eski veritabanı silindi: `instance/filmler.db` (temiz başlangıç için)
- [ ] Demo modunda sunucu açık: `$env:XSS_DEMO="1"; .venv\Scripts\python run.py`
- [ ] Tarayıcıda prova yapıldı (alert açılıyor mu, CSP Console'da görünüyor mu)
- [ ] Tarayıcıda F12 Geliştirici Araçları açık, Console sekmesi seçili
- [ ] Sunucu terminali görünür (CSP ihlali logları burada düşer)
- [ ] Demo kullanıcısı önceden kaydedildi (ör. `saldirgan` / `sifre12345`)
- [ ] Payload'lar `/demo/` sayfasından kopyalanmaya hazır

## Önerilen slayt akışı

### 1. Problem: XSS nedir? (2 dk)

- Saldırganın, kurbanın tarayıcısında **sitenin kendi kimliğiyle** JavaScript çalıştırması.
- Üç tür: **Stored** (yorum gibi kaydedilen, bizim senaryomuz), **Reflected** (URL'den yansıyan, arama sayfası), **DOM tabanlı** (istemci JS'inde).
- Neden tehlikeli: oturum ele geçirme, kullanıcı adına işlem yapma, sahte giriş formu (phishing), sayfa tahrifatı.
- OWASP Top 10 listesinde "Injection" kategorisi altında yer alır (madde numarası sürüme göre değişir; sunumdan önce güncel listeye bakın).

### 2. Neden film yorumları? (1 dk)

- Yorumlar **herkesin yazabildiği** ve **herkesin gördüğü** içerik: stored XSS'in klasik hedefi.
- Kullanıcılar biçimlendirme (kalın, italik, link) ister. Geliştiricinin "kolay yol"u şablona `|safe` eklemektir. Asıl zafiyet buradan doğar.

### 3. Canlı demo: saldırı (4 dk)

Aşağıdaki [Demo senaryosu](#demo-senaryosu) bölümünü takip edin.

### 4. Savunma katmanları (5 dk)

Her katman için ilgili dosyayı ekranda gösterin; kodda `GÜVENLİK:` ile başlayan yorumlar anlatım içindir.

| Katman | Dosya | Anlatılacak tek cümle |
|---|---|---|
| Autoescape | `templates/*.html` | `{{ }}` her şeyi metne çevirir; `\|safe` bilinçli ve tek noktada |
| nh3 sanitizer | `app/sanitizer.py` | Kara liste değil beyaz liste: izin verilmeyen her şey silinir |
| CSP | `app/security_headers.py` | Sızan bir script olsa bile tarayıcı çalıştırmaz |
| Etki azaltma | `app/__init__.py` | HttpOnly çerez, CSRF token, SameSite |

### 5. Testler (2 dk)

- 134 otomatik test. Öne çıkanlar:
  - 36 bilinen saldırı kalıbı (OWASP ve PortSwigger cheat sheet'lerinden)
  - **Idempotency testi:** temiz çıktı tekrar temizlenince değişmemeli; değişirse mXSS riski var demektir
  - **Kod denetimi testleri:** biri şablona yeni `|safe` veya inline script eklerse test kırılır. Güvenlik kararı kodda "korunuyor".
- Ekranda `python -m pytest -q` çalıştırın.

### 6. Sınırlar ve sonuç (1 dk)

- README'deki "Bilinen sınırlar" bölümü: bellekteki rate limit sayaçları, HTTPS, 2FA yokluğu.
- Ana mesaj: **Tek bir önleme güvenme.** Doğrulama + kaçış + temizleme + CSP + etki azaltma.

## Demo senaryosu

Her adımda "beklenen" sonucu önceden söyleyin, sonra gösterin.

**Hazırlık:** `saldirgan` kullanıcısıyla giriş yapın. Bir filmin (ör. Matrix) normal sayfasına aşağıdaki yorumları ekleyin:

1. `<b>Harika</b> bir film, <i>kesinlikle</i> izleyin! <a href="https://www.imdb.com/">IMDb</a>` (masum biçimlendirme)
2. `<img src=x onerror="alert('XSS: onerror')">`
3. `<img src=x onerror="alert('Cerezler: ' + document.cookie)">`
4. Sayfa tahrifatı payload'ı (`/demo/` sayfasındaki listeden)

**Adım 1: `zafiyetli` modu** (`/demo/` > Matrix > zafiyetli)
- Alert açılır. "Bu yorum her ziyaretçinin tarayıcısında çalışır."
- Çerez alert'inde oturum çerezi **görünmez**: HttpOnly'nin etkisi. "Ama XSS yine de kullanıcı adına istek atabilir; bu yüzden asıl hedef XSS'i hiç oluşturmamak."
- Kırmızı tahrifat ekranı sayfayı kaplar. Sayfadaki linkler artık tıklanamaz; sonraki moda adres çubuğundan geçin (URL'nin sonundaki `zafiyetli` yerine `sadece-csp` yazın).

**Adım 2: `sadece-csp` modu**
- Sayfanın kaynağında (Ctrl+U) zararlı HTML **duruyor**, ama hiçbir şey çalışmıyor.
- F12 Console'da `Refused to execute inline event handler...` benzeri CSP hataları.
- Sunucu terminalinde `CSP ihlali` logları: "Saldırıyı sadece engellemiyoruz, tespit de ediyoruz."

**Adım 3: `sadece-nh3` modu ve "ham / temiz" sayfası**
- CSP yok ama zararlı kısımlar sunucuda silinmiş; kalın yazı ve IMDb linki duruyor.
- "ham / temiz" sayfasında sol sütun: kullanıcının gönderdiği; sağ sütun: veritabanına kaydedilen temiz HTML.
- IMDb linkine otomatik eklenen `rel="noopener noreferrer nofollow"` niteliğini gösterin.

**Adım 4: `guvenli` modu / normal film sayfası**
- İki katman birlikte. "Sitenin gerçek hali bu; demo modu kapalıyken zafiyetli sayfalar hiç yok."

**Bonus: reflected XSS** (normal sitede, demo gerekmez)
- Arama kutusuna `"><img src=x onerror=alert(1)>` yazın. Sayfada metin olarak görünür: autoescape.

**Sıfırlama:** `/demo/` > "Tüm yorumları sil".

## Olası sorular ve cevaplar

**S: Neden girdi kaydedilirken HTML karakterlerini silmiyorsunuz da çıktıda kaçış yapıyorsunuz?**
C: Aynı veri farklı bağlamlarda (HTML, JSON, e-posta) kullanılabilir; her bağlamın kaçış kuralı farklıdır. Doğru yer, verinin kullanıldığı yerdir. Biz ikisini birleştirdik: biçimlendirmeye izin verdiğimiz tek alan (yorum) kayıtta nh3 ile temizleniyor, geri kalan her şey çıktıda autoescape ile kaçışlanıyor.

**S: Hem ham hem temiz yorumu saklamak risk değil mi?**
C: Ham alan hiçbir şablonda `|safe` ile basılmıyor ve bunu bir test denetliyor. Faydası: izin listesini değiştirirsek (ör. bir etiketi kaldırırsak) tüm eski yorumları yeniden temizleyebiliriz.

**S: Neden kendi regex'inizi yazmadınız?**
C: Tarayıcılar bozuk HTML'i çok farklı şekillerde "onarır". Regex bu kuralları bilmez; tarayıcının temizleyiciden farklı yorumladığı bir girdi mXSS açığı olur. nh3, tarayıcıların kullandığı HTML5 ayrıştırma algoritmasını kullanır.

**S: Neden bleach değil?**
C: bleach 2023'te kullanımdan kaldırıldı (deprecated). nh3, Rust'taki ammonia kütüphanesine dayanır; hızlı ve aktif olarak geliştiriliyor.

**S: Kara liste ile beyaz liste farkı?**
C: Kara liste "bilinen kötüleri" yasaklar; yeni bir etiket veya kodlama hilesi listede yoksa geçer. Beyaz liste sadece bilinen iyileri kabul eder; bilinmeyen her şey reddedilir. Testlerdeki `JaVaScRiPt:`, `&#106;avascript:` ve tab karakterli varyantlar, kara listenin neden yetmeyeceğini gösterir.

**S: CSP varken nh3'e neden gerek var (veya tersi)?**
C: CSP'yi eski tarayıcılar tam desteklemeyebilir ve CSP her saldırıyı durdurmaz. Örneğin izinli etiketlerle yapılan bir sahte form veya link hâlâ görünebilir. nh3'te bir hata çıkarsa da CSP devreye girer. Demo matrisi tam olarak bunu gösteriyor.

**S: `script-src 'self'` neden yeterli? Nonce veya `strict-dynamic` kullanmadınız.**
C: Sayfalarımızda hiç inline script yok ve sunucumuz kullanıcı tarafından yüklenen dosya veya JSONP ucu barındırmıyor. Saldırganın kendi sunucumuzdan script yükletebileceği bir yol yok. İleride inline script gerekirse nonce tabanlı CSP'ye geçilir.

**S: HttpOnly varsa XSS'in ne zararı kalır?**
C: Çerezi çalamaz ama kullanıcının tarayıcısında, kullanıcının oturumuyla istek atabilir: yorum yazabilir, sayfadaki CSRF token'ı okuyup form gönderebilir, sahte giriş formu gösterebilir. HttpOnly etkiyi azaltır, XSS'i önlemez.

**S: `X-XSS-Protection` neden 0? Açmak daha güvenli olmaz mı?**
C: Bu filtre Chrome ve Edge'den kaldırıldı, Firefox ise hiç desteklemedi. Açık olduğu dönemde kendisi siteler arası bilgi sızdırma açıklarına yol açtı. OWASP önerisi kapatmak ve CSP kullanmaktır.

**S: Autoescape her bağlamda korur mu?**
C: Hayır. HTML metni ve tırnaklı nitelik değerlerinde korur. Tırnaksız nitelik, `<script>` bloğu içi, `href` içindeki URL ve CSS bağlamlarında yetmez. Bu yüzden kullanıcı verisini bu bağlamlara hiç koymuyoruz; linkler `url_for` ile üretiliyor, kullanıcı linkleri ise nh3 tarafından şema kontrolünden geçiyor.

**S: Demo modu projeye zafiyet eklemiyor mu?**
C: Üç kilitle sınırlandı: varsayılan kapalı (adresler hiç yok), sadece yerel IP, ve URL'den girdi almıyor. Testler üçünü de doğruluyor. Zafiyetli satır kodda açıkça işaretli ve `|safe` denetim testinde izin listesinde ayrıca yazıyor.

**S: DOM tabanlı XSS'e karşı ne yaptınız?**
C: Uygulamada istemci tarafı JavaScript yok, dolayısıyla bu türün saldırı yüzeyi yok. JS eklenirse kural: kullanıcı verisi `innerHTML` ile değil `textContent` ile yazılır; CSP de ek koruma sağlar.

**S: SQL injection?**
C: Konumuz değil ama tüm sorgular SQLAlchemy ile parametreli. Aramada `%` ve `_` joker karakterleri de kaçışlanıyor (`autoescape=True`), testi var.

## Kaynaklar

- OWASP Cross Site Scripting Prevention Cheat Sheet
- OWASP XSS Filter Evasion Cheat Sheet
- OWASP Content Security Policy Cheat Sheet
- OWASP HTTP Headers Cheat Sheet
- PortSwigger Web Security Academy: Cross-site scripting
- MDN Web Docs: Content-Security-Policy
- nh3 dokümantasyonu: https://nh3.readthedocs.io
