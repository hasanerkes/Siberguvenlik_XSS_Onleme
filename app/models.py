"""Veritabani modelleri."""
from datetime import datetime, timezone

from werkzeug.security import check_password_hash, generate_password_hash

from . import db


def _now():
    return datetime.now(timezone.utc)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(30), unique=True, nullable=False)
    # GUVENLIK: Sifre asla duz metin saklanmaz; sadece tuzlu hash saklanir.
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=_now)

    comments = db.relationship("Comment", back_populates="user")
    # Kullanici silinirse acik oturumlari da silinir.
    sessions = db.relationship("LoginSession", cascade="all, delete-orphan")

    def set_password(self, password):
        # Werkzeug varsayilani: scrypt + rastgele tuz
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        # Sabit zamanli karsilastirma kullanir (timing saldirisina karsi)
        return check_password_hash(self.password_hash, password)


class LoginSession(db.Model):
    """Sunucudaki oturum kaydi (bkz. app/sessions.py)."""
    id = db.Column(db.Integer, primary_key=True)
    # GUVENLIK: Anahtarin kendisi degil SHA-256 ozeti saklanir.
    token_hash = db.Column(db.String(64), unique=True, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    # Unix zamani (saniye). Giriste bir kez yazilir, sonradan uzatilmaz.
    expires_at = db.Column(db.Integer, nullable=False)


class Movie(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    year = db.Column(db.Integer)
    director = db.Column(db.String(120))
    description = db.Column(db.Text)

    comments = db.relationship(
        "Comment",
        back_populates="movie",
        order_by="Comment.created_at.desc(), Comment.id.desc()",
        cascade="all, delete-orphan",
    )


class Comment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    # Kullanicinin yazdigi ham metin. ASLA sayfaya |safe ile basilmaz.
    # Saklanma sebebi: izin listesi ileride degisirse yorumlar yeniden
    # temizlenebilir (denetim/audit icin de faydali).
    body = db.Column(db.Text, nullable=False)
    # GUVENLIK: nh3 ile kayit aninda temizlenmis HTML. Sayfada sadece bu
    # alan |safe ile gosterilir.
    body_html = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=_now)

    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    movie_id = db.Column(db.Integer, db.ForeignKey("movie.id"), nullable=False)

    user = db.relationship("User", back_populates="comments")
    movie = db.relationship("Movie", back_populates="comments")
