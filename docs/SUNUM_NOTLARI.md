# Sunum Notları: Film Yorumlarında XSS Önleme

Takım içi kullanım için. BLMS418 Siber Güvenlik, 4 Aralık 2026.
Sunanlar: Hasan Erkeş, Hasan Emre Geriş.

Toplam süre hedefi: **yaklaşık 20 dakika** (slaytlar ~15 dk + canlı demo ~4-5 dk), ardından soru-cevap.
Demo bir sorun çıkarırsa atlanır: aynı sonuçlar slayt 3, 7 ve 8'deki ekran görüntülerinde var.

---

## 1. Sunumdan önce (evde veya sınıfa girmeden, ~10 dk)

Komutların hepsi proje klasöründe, PowerShell'de çalıştırılır.

| #   | Yapılacak                    | Komut / nasıl                                                                        |
| --- | ---------------------------- | ------------------------------------------------------------------------------------ |
| 1   | Testler geçiyor mu?          | `.venv\Scripts\python -m pytest -q` → **282 passed** görülmeli                       |
| 2   | Demo verisini hazırla        | `.venv\Scripts\python demo_hazirla.py`                                               |
| 3   | Sunucuyu demo modunda başlat | `$env:XSS_DEMO="1"; .venv\Scripts\python run.py`                                     |
| 4   | Tarayıcıda prova             | `http://127.0.0.1:5000/demo/` açılıyor mu, zafiyetli modda uyarı kutuları çıkıyor mu |
| 5   | Sekmeleri hazırla            | Aşağıdaki "Hazır sekmeler" listesi                                                   |
| 6   | Sunum dosyası                | `siber_konu_sunum_dolu.pptx`, Sunucu Görünümü (konuşmacı notları görünsün)           |

**Ne yapar `demo_hazirla.py`?**

- `demo_saldirgan` adlı test hesabını oluşturur. Şifresi: `film-sunumu-2026` (sadece bu bilgisayardaki demo hesabı).
- Esaretin Bedeli (film 1) sayfasındaki yorumları silip 8 hazır saldırı yorumunu ekler.
- Bu yüzden sunumda yorumları elle yazmaya gerek yok. Elle yazılırsa **dakikada en fazla 5 yorum** gönderilebilir (yorum sınırı), 6. yorum "Çok hızlı yorum gönderiyorsunuz" uyarısı verir.

**Hazır sekmeler** (Chrome'da bu sırayla açık dursun):

1. `http://127.0.0.1:5000/demo/karsilastir/1`: ham / temiz karşılaştırması
2. `http://127.0.0.1:5000/demo/film/1/zafiyetli`: **bunu önceden açmayın**, sunumda açılacak (uyarı kutuları açılınca çıkar)
3. `http://127.0.0.1:5000/film/1`: sitenin normal hali
4. `http://127.0.0.1:5000/giris`: hesap kilidi demosu için

F12 (Geliştirici Araçları) > **Console** sekmesini önceden açmak sadece-csp adımında işe yarar.

**Dikkat:**

- Demo modunda her sayfanın üstünde kırmızı "DEMO MODU AÇIK" şeridi görünür. Bu normaldir; demo modu kapalıyken bu sayfalar hiç yoktur (404).
- Sunucuyu yeniden başlatırsanız giriş kilitleri ve yorum sınırları sıfırlanır (sayaçlar bellekte tutulur).
- Projeyi normal başlatmak (demo kapalı) için: `$env:XSS_DEMO=$null; .venv\Scripts\python run.py`

---

## 2. Slayt slayt akış

| Slayt | Başlık                                                      | Sunan                                       | Süre             |
| ----- | ----------------------------------------------------------- | ------------------------------------------- | ---------------- |
| 1     | Kapak                                                       | Hasan Erkeş                                 | 0,5 dk           |
| 2     | Ekip ve görev dağılımı                                      | Hasan Emre Geriş                            | 1 dk             |
| 3     | XSS nedir? Tek bir yorumla saldırı                          | Hasan Erkeş                                 | 1,5 dk           |
| 4     | Yazılım projesi ve güvenlik kapsamı                         | Hasan Emre Geriş                            | 1,5 dk           |
| 5     | Risk ve olası etkisi                                        | Hasan Erkeş (R1, R2), Hasan Emre Geriş (R3) | 2,5 dk           |
| 6     | Güvenlik önlemi ve gerekçesi                                | Hasan Erkeş (R1, R2), Hasan Emre Geriş (R3) | 2,5 dk           |
| 7     | Projeden kanıt (Şekil 2) + **XSS demosu**                   | Hasan Erkeş                                 | 2 dk + 3 dk demo |
| 8     | Tarayıcı testi ve hesap kilidi (Şekil 3) + **kilit demosu** | Hasan Emre Geriş                            | 2 dk + 1 dk demo |
| 9     | Sonuç, sınırlılık ve sonraki kontrol                        | Hasan Emre Geriş                            | 1,5 dk           |
| 10    | Kaynaklar ve sorular                                        | Hasan Emre Geriş                            | 0,5 dk           |

Her slaytın ayrıntılı konuşmacı notu PowerPoint'te slaytın altındaki "Notlar" alanında.

### Slayt 3: XSS nedir? (anlatım için)

- Tek cümle: **"Saldırgan yorum yerine kod yazar; site bunu olduğu gibi gösterirse, filmi açan herkesin tarayıcısı o kodu çalıştırır."**
- Şekil 1'deki iki ekran **aynı sayfa, aynı yorumlar**. Fark sadece korumanın açık olup olmaması.
- Neden tehlikeli: kullanıcının oturumuyla işlem yapılabilir, sahte giriş formu gösterilebilir, sayfa tahrif edilebilir.
- Üç tür XSS var; bizi ilgilendiren ikisi:
   - **Kalıcı (stored):** yorum gibi veritabanına kaydedilip herkese gösterilen. Ana senaryomuz (R1).
   - **Yansıyan (reflected):** arama gibi, URL'deki girdinin sayfaya geri yazılması (R2).
   - DOM tabanlı: tarayıcıdaki JavaScript'ten kaynaklanır. Sitede istemci JavaScript'i olmadığı için kapsam dışı.

### Slayt 5-6: Riskler ve önlemler (kim neyi söyler)

- **Hasan Erkeş, R1:** "Yorumlar herkese açık; tek bir zararlı yorum, filmi açan herkesi etkiler. Bu yüzden önce R1'i ele aldık."
- **Hasan Emre Geriş, önlem:** iki katman.
   - Temizleyici (nh3): yorumu kaydetmeden önce sadece izin verilen etiketleri bırakır (kalın, italik, liste, https link). Geri kalan her şey silinir. Bu bir **izin listesi**: "kötüleri yasakla" değil, "iyileri kabul et".
   - Tarayıcı kuralı (CSP): sunucu her sayfayla birlikte tarayıcıya "sadece bu sitenin kendi .js dosyalarını çalıştır" der. Temizleyici bir şeyi kaçırsa bile tarayıcı çalıştırmaz.
- **Hasan Erkeş, R2:** autoescape: kullanıcının yazdığı `<` ve `>` işaretleri ekranda yazı olarak görünür, kod olarak yorumlanmaz.
- **Hasan Emre Geriş, R3:** "XSS saldırısı için saldırganın güvenilen bir hesaba ihtiyacı var. Şifre tahminini zorlaştırdık."
   - Aynı hesaba 15 dakikada 5 yanlış şifre → hesap 15 dk kilitlenir. Aynı bilgisayardan 20 yanlış deneme → o bilgisayar kilitlenir.
   - Şifre en az 10 karakter; "1234567890", "galatasaray" gibi yaygın şifreler ve kullanıcı adını içeren şifreler reddedilir.
   - Dezavantajı dürüstçe söyleyin: başkası bilerek yanlış şifre girip bir hesabı 15 dk kilitleyebilir.

---

## 3. Canlı demo senaryosu

Her adımda **önce ne olacağını söyleyin, sonra gösterin.**

### Demo A: XSS (Hasan Erkeş, slayt 7'den sonra, ~3 dk)

**A1. Ham / temiz karşılaştırma** (sekme 1: `/demo/karsilastir/1`)

- "Sol sütun saldırganın yazdığı, sağ sütun veritabanına kaydedilen hali."
- `<script>`, `onerror`, `svg onload` satırlarında sağ taraf **boş**: zararlı kod tamamen silindi.
- `javascript:` linkte link adresi silindi, sadece "Fragmanı izle" yazısı kaldı.
- Son satırda kalın, italik yazı ve IMDb linki **duruyor**; linke otomatik `rel="noopener noreferrer nofollow"` eklendi.

**A2. Korumasız mod** (adres: `/demo/film/1/zafiyetli`)

- Söyleyin: "Şimdi iki korumayı da kapatıyoruz. Bu sayfa sitenin korumasız olsaydı nasıl görüneceğini gösteriyor."
- Sırayla **4 uyarı kutusu** açılır. Her birinde "Tamam"a basın:
   1. `XSS: onerror`
   2. `Cerezler: ` → **çerez boş görünür**. "Oturum çerezimiz HttpOnly; JavaScript onu okuyamıyor. Ama kod yine de kullanıcı adına işlem yapabilir, o yüzden asıl hedef kodun hiç çalışmaması."
   3. `XSS: script etiketi`
   4. `XSS: svg onload`
- Ardından ekranı kırmızı **"Bu site hacklendi!"** kaplar. Sayfadaki linkler artık tıklanamaz; sonraki moda adres çubuğundan geçin.

**A3. Sadece tarayıcı kuralı** (adres çubuğunda `zafiyetli` yerine `sadece-csp` yazın)

- "Temizleyiciyi kapattık; zararlı kod sayfanın içinde duruyor. Ama CSP açık."
- Hiçbir uyarı kutusu açılmaz, sayfa bozulmaz.
- İsterseniz F12 > Console: kırmızı `Refused to execute inline event handler...` satırları. "Tarayıcı kodu gördü ve reddetti."
- Sunucu terminalinde `CSP ihlali` satırları: "Saldırıyı sadece durdurmuyoruz, kayda da geçiyor."

**A4. Normal site** (sekme 3: `/film/1`)

- "Sitenin gerçek hali: iki koruma birlikte. Aynı 8 yorum, hepsi zararsız metin."

### Demo B: Hesap kilidi (Hasan Emre Geriş, slayt 8'den sonra, ~1 dk)

Sekme 4: `/giris`. **Kullanıcı adı olarak `kilit_testi` yazın** (demo hesabını kilitlememek için; olmayan bir hesapta da kilit aynı çalışır).

1. Rastgele yanlış şifreyle 5 kez "Giriş Yap": her seferinde "Kullanıcı adı veya şifre hatalı."
2. 6. deneme: **"Çok fazla deneme yapıldı. Lütfen 15 dakika sonra tekrar deneyin."**
3. Söyleyin: "Hesabın var olup olmadığını da ele vermiyor: olmayan bir kullanıcı adında da mesaj aynı. Kullanıcı yokken bile şifre kontrolü yapılıyor ki cevap süresinden de anlaşılmasın."

Bonus (zaman kalırsa, normal sitede): arama kutusuna `"><img src=x onerror=alert(1)>` yazın → sayfada **yazı olarak** görünür, uyarı kutusu açılmaz (autoescape, R2).

**Sunumdan sonra:** `/demo/` sayfasının altındaki "Tüm yorumları sil" düğmesi yorumları temizler. Tekrar hazırlamak için `demo_hazirla.py` yeterli.

---

## 4. Testler (sorulursa veya slayt 8'de)

- Toplam **282 otomatik test**, hepsi geçiyor (`python -m pytest -q`).
- Hasan Erkeş'in testleri (134): 36 bilinen XSS saldırı kalıbı, temizleyicinin tekrar uygulanınca aynı sonucu vermesi (mXSS kontrolü), güvenlik başlıkları, demo modunun kilitleri.
- Hasan Emre Geriş'in testleri (148): şifre kuralları, hesap kilidi, istek sınırları, oturum, her film sayfası. **5 tanesi gerçek Chrome'da çalışır** (Playwright):

   | Mod                   | Uyarı kutusu | CSP engellemesi |
   | --------------------- | ------------ | --------------- |
   | Korumasız (zafiyetli) | 4            | 0               |
   | Sadece CSP            | 0            | 5               |
   | Sadece temizleyici    | 0            | 0               |
   | Güvenli               | 0            | 0               |

   Korumasız satır **kontrol grubu**: saldırılar orada gerçekten çalıştığı için diğer satırlardaki "0" anlamlı.

- **Kod denetimi testleri:** birisi şablona yeni bir `|safe` veya satır içi script eklerse test kırılır. Güvenlik kararı kodda "korunuyor".
- Testlerin yakaladığı gerçek bir hata: kilit mesajı "15 dakika" yerine "16 dakika" diyordu (bir saniyelik yuvarlama hatası). Düzeltildi.

---

## 5. Olası sorular ve cevaplar

### XSS ve temizleme (Hasan Erkeş)

**S: Neden kendi regex'inizi yazmadınız?**
C: Tarayıcılar bozuk HTML'i çok farklı şekillerde "onarır". Regex bu kuralları bilmez; tarayıcının temizleyiciden farklı yorumladığı bir girdi açık oluşturur (mXSS). nh3, tarayıcıların kullandığı HTML5 ayrıştırma kurallarını kullanır.

**S: Kara liste ile izin listesi (beyaz liste) farkı?**
C: Kara liste bilinen kötüleri yasaklar; listede olmayan yeni bir hile geçer. İzin listesi sadece bilinen iyileri kabul eder, bilinmeyen her şey silinir. Testlerdeki `JaVaScRiPt:` ve `&#106;avascript:` gibi varyantlar kara listenin neden yetmeyeceğini gösteriyor.

**S: CSP varken temizleyiciye neden gerek var (veya tersi)?**
C: Biri atlatılırsa diğeri durdurur. CSP'yi eski tarayıcılar tam desteklemeyebilir ve izinli etiketlerle yapılan sahte bir form CSP'den geçebilir. Temizleyicide bir hata çıkarsa da CSP devreye girer. Chrome testindeki "sadece CSP" satırı bunu ölçüyor.

**S: Neden bleach değil?**
C: bleach 2023'te kullanımdan kaldırıldı. nh3, Rust'taki ammonia kütüphanesine dayanır ve aktif olarak geliştiriliyor.

**S: Neden yorumun hem ham hem temiz halini saklıyorsunuz?**
C: Ham hali hiçbir sayfada HTML olarak basılmıyor (bunu bir test denetliyor). Faydası: izin listesini değiştirirsek eski yorumları yeniden temizleyebiliriz.

**S: HttpOnly varsa XSS'in ne zararı kalır?**
C: Çerezi çalamaz ama kullanıcının tarayıcısında, onun oturumuyla istek atabilir: yorum yazabilir, sahte giriş formu gösterebilir. HttpOnly etkiyi azaltır, XSS'i önlemez.

**S: Autoescape her yerde korur mu?**
C: HTML metni ve tırnaklı nitelik değerlerinde korur. `<script>` bloğu, tırnaksız nitelik ve CSS içinde yetmez. Bu yüzden kullanıcı verisini o bağlamlara hiç koymuyoruz.

**S: Demo modu projeye açık eklemiyor mu?**
C: Üç kilit var: varsayılan kapalı (adresler hiç yok, 404), sadece bu bilgisayardan erişilir, saldırı girdisi URL'den alınmaz. Üçünü de testler doğruluyor.

**S: `X-XSS-Protection` neden 0?**
C: Bu eski tarayıcı filtresi Chrome ve Edge'den kaldırıldı ve kendisi bilgi sızdırma açıklarına yol açtı. OWASP önerisi kapatmak ve CSP kullanmak.

### Hesap güvenliği ve testler (Hasan Emre Geriş)

**S: Neden "büyük harf + rakam + sembol zorunlu" kuralı yok?**
C: NIST SP 800-63B'nin önerisi: bu kurallar insanları "Sifre1!" gibi tahmin edilebilir kalıplara itiyor. Uzunluk (en az 10) ve yaygın şifre listesi daha etkili.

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
C: Kapsam dışında kaldı; raporda "açık kalan iş" olarak yazdık. Şifre sıfırlama ve HTTPS de yayına geçmeden yapılması gerekenler arasında.

**S: SQL injection?**
C: Konumuz değil ama tüm sorgular SQLAlchemy ile parametreli. Aramadaki `%` ve `_` karakterleri de kaçışlanıyor; testi var.

---

## Kaynaklar

- OWASP Cross Site Scripting Prevention Cheat Sheet
- OWASP Authentication Cheat Sheet
- W3C Content Security Policy Level 3
- NIST SP 800-63B: Digital Identity Guidelines
- nh3 dokümantasyonu: https://nh3.readthedocs.io
- PortSwigger Web Security Academy: Cross-site scripting
