"""Şifre politikası.

GÜVENLİK: NIST SP 800-63B ve OWASP önerilerine göre:
  - Uzunluk, karmaşıklık kurallarından (büyük harf + sembol zorunluluğu vb.)
    daha önemlidir. Bu kurallar kullanıcıları "Sifre1!" gibi tahmin edilebilir
    kalıplara iter; bu yüzden zorunlu tutulmaz.
  - Bilinen/sık kullanılan şifreler reddedilir (sızıntı listelerinin başında
    yer alırlar; credential stuffing saldırılarında ilk denenenlerdir).
  - Şifre kullanıcı adını içeremez.
  - Üst sınır vardır: hash fonksiyonuna megabaytlarca veri gönderilerek
    sunucunun yorulması (DoS) engellenir. 128 karakter, parola yöneticilerinin
    ürettiği uzun şifreler için fazlasıyla yeterlidir.
"""

MIN_PASSWORD_LEN = 10
MAX_PASSWORD_LEN = 128

# Sızıntı listelerinde en sık görülen şifrelerden küçük bir seçki (TR + EN).
# Gerçek bir sistemde Have I Been Pwned "Pwned Passwords" k-anonymity API'si
# veya on binlerce kayıtlık bir liste kullanılmalıdır.
COMMON_PASSWORDS = frozenset(
    p.lower()
    for p in """
    123456789 1234567890 12345678910 0123456789 1111111111 0000000000
    1234567899 9876543210 1q2w3e4r5t 1qaz2wsx3edc qwertyuiop qwerty1234
    qwerty12345 asdfghjkl1 password12 password123 password1234 passw0rd123
    iloveyou123 abc1234567 abcdefghij aaaaaaaaaa letmein123 welcome123
    admin12345 administrator football123 baseball123 sunshine12 princess12
    monkey1234 dragon1234 superman12 trustno1234 starwars12 whatever12
    sifre12345 sifre123456 parola1234 parola12345 sifresifre 1234567890a
    galatasaray fenerbahce besiktas123 trabzonspor galatasaray1905
    fenerbahce1907 besiktas1903 turkiye1923 istanbul34 ankara0606
    asdasdasd123 qweqweqwe1 zxcvbnm123 mustafakemal ataturk1881
    """.split()
)


def check_password(password, username=""):
    """Şifre uygunsa None, değilse kullanıcıya gösterilecek hata mesajını döndürür."""
    if len(password) < MIN_PASSWORD_LEN:
        return f"Şifre en az {MIN_PASSWORD_LEN} karakter olmalı."
    if len(password) > MAX_PASSWORD_LEN:
        return f"Şifre en fazla {MAX_PASSWORD_LEN} karakter olabilir."
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        return "Bu şifre çok yaygın ve kolay tahmin edilir. Lütfen başka bir şifre seçin."
    if len(set(password)) < 4:
        return "Şifre en az 4 farklı karakter içermeli."
    if username and username.lower() in lowered:
        return "Şifre kullanıcı adınızı içeremez."
    return None
