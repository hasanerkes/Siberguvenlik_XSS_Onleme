# Sunum Notları: Film Yorumlarında XSS Önleme

Takım içi kullanım için. BLMS418 Siber Güvenlik.
Sunanlar: Hasan Erkeş, Hasan Emre Geriş.

Süre hedefi: **yaklaşık 19 dakika** (slaytlar 15,5 dk + canlı demo 3,5 dk), ardından soru-cevap. Hocanın verdiği süre 15–20 dakika.
Demo sorun çıkarırsa atlayın: aynı sonuçlar slayt 3, 8, 9 ve 10'da var.

---

## 1. Sunumdan önce (~10 dk)

Komutlar proje klasöründe, PowerShell'de çalıştırılır.

| # | Yapılacak | Komut / nasıl |
|---|---|---|
| 1 | Testler geçiyor mu? | `.venv\Scripts\python -m pytest -q` → **367 passed** görülmeli (Playwright kurulu değilse 354 passed, 1 skipped) |
| 2 | Demo verisini hazırla | `.venv\Scripts\python demo_hazirla.py` |
| 3 | Sunucuyu demo modunda başlat | `$env:XSS_DEMO="1"; .venv\Scripts\python run.py` |
| 4 | İki tarayıcıda giriş yap | Chrome ve Edge'de `http://127.0.0.1:5000/giris`; kullanıcı `demo_saldirgan`, şifre `film-sunumu-2026` |
| 5 | Sekmeleri hazırla | Aşağıdaki liste |
| 6 | Sunum dosyası | `siber_konu_sunum_final.pptx`, Sunucu Görünümü |

`demo_hazirla.py` ne yapar: `demo_saldirgan` hesabını oluşturur (yalnızca bu bilgisayarda); Esaretin Bedeli sayfasına 7 saldırı ve 1 zararsız yorum, Baba sayfasına yönlendirme saldırısı ekler. İki filmdeki eski yorumları siler.

**Chrome sekmeleri:**

1. `http://127.0.0.1:5000/film/1`: sitenin normal hali
2. `http://127.0.0.1:5000/hesap`: oturum demosu
3. Boş sekme: zafiyetli sayfa burada açılacak. **Önceden açmayın**, uyarı kutuları hemen çıkar.

**Edge:** `http://127.0.0.1:5000/hesap` açık dursun.

**Dikkat:**

- Sunucuyu yeniden başlatırsanız oturumlar düşer; 4. adımı tekrarlayın.
- Oturum girişten 2 saat sonra kapanır. Girişi sunumdan hemen önce yapın.
- Demo modunda sayfaların üstünde kırmızı "DEMO MODU AÇIK" şeridi görünür. Normaldir.

---

## 2. Slayt slayt akış

| Slayt | Başlık | Sunan | Süre |
|---|---|---|---|
| 1 | Kapak | Hasan Erkeş | 0,5 dk |
| 2 | Ekip ve görev dağılımı | Hasan Erkeş | 0,5 dk |
| 3 | XSS nedir? + güvenlik sorusu | Hasan Erkeş | 1,5 dk |
| 4 | Yazılım projesi ve güvenlik kapsamı | Hasan Erkeş | 1 dk |
| 5 | Bir yorumun yolu ve koruma katmanları | Hasan Emre Geriş | 1,5 dk |
| 6 | Risk ve olası etkisi | Hasan Erkeş (R1, R2), Hasan Emre Geriş (R3) | 2 dk |
| 7 | Güvenlik önlemi ve gerekçesi | Hasan Erkeş (R1, R2), Hasan Emre Geriş (R3) | 2 dk |
| 8 | Kanıt: temizleyici + **Demo A** | Hasan Erkeş | 1,5 + 2,5 dk |
| 9 | Kanıt: tek katman yetmiyor | Hasan Emre Geriş | 1,5 dk |
| 10 | Kanıt: oturum + **Demo B** | Hasan Emre Geriş | 1,5 + 1 dk |
| 11 | Sonuç, sınırlılık ve sonraki kontrol | Hasan Emre Geriş | 1,5 dk |
| 12 | Kaynaklar ve sorular | Hasan Emre Geriş | 0,5 dk |

Her slaytta ne söyleneceği PowerPoint'te "Notlar" alanında.

**Hocanın konu başlıkları nerede?** Stored/reflected XSS: slayt 3, 6. Girdi doğrulama ve çıktı kodlama: slayt 5, 7. CSP: slayt 5, 7, 9. Oturum yönetimi: slayt 5, 7, 10.

---

## 3. Canlı demo

Her adımda **önce ne olacağını söyleyin, sonra gösterin.**

### Demo A: XSS (Hasan Erkeş, slayt 8'den sonra, 2,5 dk)

1. **Koruma kapalı:** boş sekmede `/demo/film/1/zafiyetli`. Dört uyarı kutusu açılır, hepsine "Tamam" deyin. "Cerezler:" kutusu **boştur**: oturum çerezi HttpOnly, kod onu okuyamıyor. Sonra sayfayı "Bu site hacklendi!" kaplar.
2. **Sadece CSP:** adres çubuğunda `zafiyetli` yerine `sadece-csp` yazın. Zararlı etiketler sayfada durduğu halde hiçbir kutu açılmaz.
3. **CSP'nin sınırı:** adreste filmi 2 yapın: `/demo/film/2/sadece-csp`. Tarayıcı kendiliğinden "Yönlendirildiniz" sayfasına gider. "Bu saldırıda JavaScript yok, CSP onu durdurmuyor."
4. **Sitenin normal hali:** `/film/2`. Aynı yorumdan geriye yalnızca "Harika film!" kalmış. "İki katmanı bu yüzden birlikte kullanıyoruz."

### Demo B: Oturum (Hasan Emre Geriş, slayt 10'dan sonra, 1 dk)

1. Chrome'da `/hesap`: "Açık oturum sayısı: 2".
2. "Tüm Cihazlardan Çık" düğmesine basın.
3. Edge'de sayfayı yenileyin: giriş sayfasına düşer. "Edge'deki çerez silinmedi; sunucudaki kayıt silindiği için artık geçersiz."

**Zaman kalırsa:** `/giris` sayfasında kullanıcı adı `kilit_testi`, rastgele şifreyle 6 deneme. Altıncıda "Çok fazla deneme yapıldı" çıkar.

**Sunumdan sonra:** `/demo/` sayfasının altındaki "Tüm yorumları sil" düğmesi yorumları temizler.

---

## 4. Testler (sorulursa)

- **367 otomatik test**, hepsi geçiyor. 134'ü ilk sürümden (Hasan Erkeş), 233'ü sonradan eklendi (Hasan Emre Geriş).
- 13'ü gerçek tarayıcıda çalışır:

| Mod | Uyarı kutusu | CSP engeli | Yönlendirme |
|---|---|---|---|
| Koruma kapalı | 4 | 0 | Gitti |
| Sadece CSP | 0 | 5 | Gitti |
| Sadece nh3 | 0 | 0 | Kaldı |
| Sitenin normal hali | 0 | 0 | Kaldı |

İlk satır **kontrol grubu**: saldırı orada gerçekten çalıştığı için diğer satırlardaki "0" anlamlı.

- Firefox ve WebKit ile çalıştırma komutu README'de. Çalıştırırsanız rapordaki "henüz çalıştırılmadı" ifadesini ve slayt 11'i güncelleyin.

---

## 5. Olası sorular ve cevaplar

### XSS ve temizleme (Hasan Erkeş)

**S: Neden kendi regex'inizi yazmadınız?**
C: Tarayıcılar bozuk HTML'i çok farklı şekillerde "onarır". Regex bu kuralları bilmez; tarayıcının temizleyiciden farklı yorumladığı bir girdi açık oluşturur (mXSS). nh3, tarayıcıların kullandığı HTML5 ayrıştırma kurallarını kullanır.

**S: Kara liste ile izin listesi (beyaz liste) farkı?**
C: Kara liste bilinen kötüleri yasaklar; listede olmayan yeni bir hile geçer. İzin listesi sadece bilinen iyileri kabul eder, bilinmeyen her şey silinir. Testlerdeki `JaVaScRiPt:` ve `&#106;avascript:` gibi varyantlar kara listenin neden yetmeyeceğini gösteriyor.

**S: CSP varken temizleyiciye neden gerek var (veya tersi)?**
C: İkisi farklı şeyleri durdurur. CSP, temizleyicinin kaçırdığı kodu tarayıcıda engeller. Ama kod içermeyen saldırıları göremez: `<meta http-equiv="refresh">` etiketi CSP açıkken ziyaretçiyi başka siteye götürdü, onu nh3 sildi. İkisini de Chrome'da ölçtük (slayt 9).

**S: Neden bleach değil?**
C: bleach 2023'te kullanımdan kaldırıldı. nh3, Rust'taki ammonia kütüphanesine dayanır ve aktif olarak geliştiriliyor.

**S: Neden yorumun hem ham hem temiz halini saklıyorsunuz?**
C: Ham hali hiçbir sayfada HTML olarak basılmıyor (bunu bir test denetliyor). Faydası: izin listesini değiştirirsek eski yorumları yeniden temizleyebiliriz.

**S: HttpOnly varsa XSS'in ne zararı kalır?**
C: Çerezi çalamaz ama kullanıcının tarayıcısında, onun oturumuyla istek atabilir: yorum yazabilir, sahte giriş formu gösterebilir. HttpOnly etkiyi azaltır, XSS'i önlemez.

**S: Autoescape her yerde korur mu?**
C: Hayır, bağlama bağlı. HTML metni ve tırnaklı nitelik değerlerinde korur. `<script>` bloğu, tırnaksız nitelik ve CSS içinde yetmez; bu yüzden kullanıcı verisini oralara hiç koymuyoruz. Link adresinde de yetmez, çünkü `javascript:` yazısında kodlanacak karakter yok; orada nh3'ün http/https izin listesi korur. Bir test, şablonlara yanlış bağlamda değişken eklenmesini engelliyor.

**S: Girdi doğrulama XSS'i önler mi?**
C: Tek başına hayır. Yorumda `<` karakteri meşru olabilir ("5 < 10"). Doğrulama beklenmeyen veriyi erken eler: uzunluk, kullanıcı adında izin listesi, görünmez karakterler. Asıl korumayı temizleme ve çıktı kodlama sağlar.

**S: Demo modu projeye açık eklemiyor mu?**
C: Üç kilit var: varsayılan kapalı (adresler hiç yok, 404), sadece bu bilgisayardan erişilir, saldırı girdisi URL'den alınmaz. Üçünü de testler doğruluyor.

**S: `X-XSS-Protection` neden 0?**
C: Bu eski tarayıcı filtresi Chrome ve Edge'den kaldırıldı ve kendisi bilgi sızdırma açıklarına yol açtı. OWASP önerisi kapatmak ve CSP kullanmak.

### Oturum, hesap güvenliği ve testler (Hasan Emre Geriş)

**S: Oturumu nasıl yönetiyorsunuz?**
C: Girişte 256 bitlik rastgele bir anahtar üretiliyor. Anahtar çerezde, SHA-256 özeti veritabanında duruyor. Her istekte çerezdeki anahtarın özeti alınıp kayıtla karşılaştırılıyor. Çıkışta kayıt siliniyor, 2 saat sonunda da geçersiz oluyor.

**S: Flask'ın kendi oturumu neden yetmedi?**
C: Flask oturumu yalnızca imzalı bir çerezde tutar, sunucuda kaydı yoktur. İmza çerezin değiştirilmesini önler ama kopyalanmasını önlemez. Denediğimizde, kopyalanan çerez çıkıştan sonra da yorum yazabildi.

**S: Neden anahtarın kendisini değil özetini saklıyorsunuz?**
C: Veritabanı sızarsa kayıtlardan çalışan bir oturum elde edilemesin diye.

**S: Şifrelerde scrypt, burada neden SHA-256?**
C: Şifreler tahmin edilebilir, bu yüzden yavaş bir özet gerekir. Oturum anahtarı 256 bit rastgele; denenerek bulunamaz, hızlı özet yeterli.

**S: Session fixation nedir?**
C: Saldırganın kurbana önceden bildiği bir oturum anahtarını kullandırmasıdır. Girişte her zaman yeni anahtar üretildiği için eski anahtar işe yaramaz.

**S: Neden "büyük harf + rakam + sembol zorunlu" kuralı yok?**
C: NIST SP 800-63B-4 böyle istiyor: bu kurallar insanları "Sifre1!" gibi tahmin edilebilir kalıplara itiyor. Aynı belge, şifre tek doğrulama yöntemiyse en az 15 karakter şart koşuyor; bizde ikinci faktör olmadığı için sınır 15.

**S: Neden en fazla 128 karakter?**
C: Şifre hash'lenirken işlemci harcanır; megabaytlarca şifre gönderilerek sunucu yorulamasın diye (DoS). Ayrıca 64 KB'tan büyük istekler hiç işlenmiyor.

**S: Hesap kilidini kötüye kullanmak mümkün mü?**
C: Evet, bu bilinen bir ödünleşim. Başkası bilerek 5 yanlış şifre girip bir hesabı 15 dk kilitleyebilir. Kilidin kısa tutulması ve kendiliğinden açılması bu yüzden. Gerçek bir sistemde CAPTCHA veya e-posta doğrulaması eklenir.

**S: Neden hem hesap hem IP bazlı kilit?**
C: Hesap bazlı kilit, farklı bilgisayarlardan tek hesaba denemeyi durdurur. IP bazlı kilit, tek bilgisayardan çok sayıda hesaba aynı şifreyi denemeyi (password spraying) durdurur.

**S: Zamanlama saldırısı (timing attack) nedir, ne yaptınız?**
C: Kullanıcı yoksa şifre kontrolü yapılmadığı için cevap daha hızlı döner; saldırgan süreye bakarak hangi kullanıcı adlarının kayıtlı olduğunu anlar. Biz kullanıcı yokken de sahte bir şifre kontrolü yapıyoruz, süre aynı kalıyor. Bunu bir test doğruluyor.

**S: Kullanıcı adları neden büyük/küçük harf duyarsız?**
C: "ali" varken "Ali" adıyla taklit hesap açılmasın diye. Kilit de harf değiştirerek aşılamıyor; bunun da testi var.

**S: Kilit sayaçları sunucu yeniden başlayınca sıfırlanıyor, bu sorun değil mi?**
C: Ders projesi için bilinçli bir tercih; README'de "bilinen sınırlar" altında yazıyor. Gerçek bir sistemde Redis gibi ortak bir depo kullanılır.

**S: Tarayıcı testi neden önemli? Diğer testler yetmez mi?**
C: Diğer testler sunucunun ne gönderdiğini kontrol ediyor. Tarayıcı testi, tarayıcının o sayfayla gerçekten ne yaptığını ölçüyor: uyarı kutusu açıldı mı, CSP engelledi mi. Kontrol grubu (korumasız mod) olduğu için ölçümün doğru çalıştığından da eminiz.

**S: İki faktörlü doğrulama (2FA) neden yok?**
C: Kapsam dışında kaldı; raporda kalan riskler arasında yazdık. Şifre sıfırlama ve HTTPS de yayına geçmeden yapılması gerekenler arasında.

**S: SQL injection?**
C: Konumuz değil ama tüm sorgular SQLAlchemy ile parametreli. Aramadaki `%` ve `_` karakterleri de kaçışlanıyor; testi var.

---

## Kaynaklar

- OWASP Cross Site Scripting Prevention Cheat Sheet
- OWASP Authentication Cheat Sheet
- W3C Content Security Policy Level 3
- OWASP Session Management Cheat Sheet
- OWASP Input Validation Cheat Sheet
- OWASP Top 10:2025, A05 Injection
- NIST SP 800-63B-4: Digital Identity Guidelines (Temmuz 2025)
- nh3 dokümantasyonu: https://nh3.readthedocs.io
- PortSwigger Web Security Academy: Cross-site scripting
