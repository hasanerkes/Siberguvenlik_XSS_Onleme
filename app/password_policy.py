"""Şifre politikası.

GÜVENLİK: NIST SP 800-63B-4 (Temmuz 2025) ve OWASP önerilerine göre:
  - Şifre tek doğrulama yöntemiyse en az 15 karakter olmalıdır. Sitede ikinci
    faktör olmadığı için bu sınır uygulanır.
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

MIN_PASSWORD_LEN = 15
MAX_PASSWORD_LEN = 128

# 15 karakteri geçtiği halde kolay tahmin edilen kalıplardan küçük bir seçki.
# Daha kısa yaygın şifreleri uzunluk sınırı zaten eler. Gerçek bir sistemde
# Have I Been Pwned "Pwned Passwords" k-anonymity API'si veya on binlerce
# kayıtlık bir liste kullanılmalıdır.
COMMON_PASSWORDS = frozenset(
    """
    123456789012345 1234567890123456 12345678901234567890 123456789101112
    123456789abcdef 1q2w3e4r5t6y7u8i 1qaz2wsx3edc4rfv qwertyuiopasdfg
    qwertyuiopasdfgh qwertyuiop12345 qwertyuiop123456 abcdefghijklmno
    abcdefghijklmnop password1234567 password12345678 passwordpassword1
    iloveyouforever administrator123 administrator1234 letmeinletmein1
    galatasaray1905 fenerbahce19071907 besiktas19031903 trabzonspor1967
    mustafakemalataturk mustafakemal1881 turkiyecumhuriyeti
    istanbul34istanbul sifresifresifre1 sifre1234567890 parola123456789
    filmincelemesitesi filminceleme123
    """.split()
)


def _is_repeated(password):
    """Tamamı aynı parçanın tekrarı mı? (ör. "sifresifresifre")"""
    # Bir metin kendi içinde kaydırılarak yeniden bulunuyorsa tekrardan oluşur.
    return password in (password + password)[1:-1]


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
    if _is_repeated(lowered):
        return "Şifre aynı parçanın tekrarından oluşamaz."
    if username and username.lower() in lowered:
        return "Şifre kullanıcı adınızı içeremez."
    return None
