"""Sunucu taraflı oturum kayıtları (iptal edilebilir oturumlar).

GÜVENLİK: Flask'ın varsayılan oturumu yalnızca İMZALI bir çerezdir; sunucuda
kaydı yoktur. Bu yüzden:
  - Çıkış yapmak sadece o tarayıcıdaki çerezi siler. Çerezin önceden alınmış
    bir kopyası çıkıştan sonra da çalışmaya devam eder.
  - Süre, her istekte çerez yenilendikçe uzar; aktif kullanılan çalıntı bir
    oturum hiç bitmez.

Çözüm: çerezde rastgele bir oturum anahtarı, veritabanında ise onun SHA-256
özeti tutulur. Kayıt silinince (çıkış, şifre değişikliği) çerezin bütün
kopyaları aynı anda geçersiz olur. Bitiş zamanı girişte bir kez yazılır ve
uzatılmaz (mutlak süre). Özet saklandığı için veritabanını okuyan biri
kayıtlardan çalışan bir oturum anahtarı üretemez.
"""
import hashlib
import secrets
import time

from flask import current_app, session

from . import db
from .models import LoginSession, User

SESSION_KEY = "sid"


def _now():
    return int(time.time())


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _current_record():
    token = session.get(SESSION_KEY)
    if not isinstance(token, str):
        return None
    return LoginSession.query.filter_by(token_hash=_hash(token)).first()


def start_session(user):
    """Girişte çağrılır: eski oturum verisini atar, yeni bir anahtar üretir."""
    # GÜVENLİK: Aynı tarayıcıdaki önceki oturum hem çerezden hem veritabanından
    # silinir ve anahtar yenilenir (session fixation önlemi).
    old = _current_record()
    if old is not None:
        db.session.delete(old)
    LoginSession.query.filter(LoginSession.expires_at <= _now()).delete()

    token = secrets.token_urlsafe(32)  # 256 bit rastgelelik
    lifetime = int(current_app.permanent_session_lifetime.total_seconds())
    db.session.add(
        LoginSession(token_hash=_hash(token), user_id=user.id, expires_at=_now() + lifetime)
    )
    db.session.commit()

    session.clear()
    session[SESSION_KEY] = token
    session.permanent = True


def current_user():
    """Çerezdeki anahtar geçerliyse kullanıcıyı, değilse None döndürür."""
    record = _current_record()
    if record is None or record.expires_at <= _now():
        return None
    return db.session.get(User, record.user_id)


def end_session():
    """Bu oturumu sunucuda iptal eder; çerezin kopyaları da çalışmaz."""
    record = _current_record()
    if record is not None:
        db.session.delete(record)
        db.session.commit()
    session.clear()


def end_all_sessions(user):
    """Kullanıcının bütün cihazlardaki oturumlarını iptal eder."""
    LoginSession.query.filter_by(user_id=user.id).delete()
    db.session.commit()
    session.clear()


def active_session_count(user):
    return LoginSession.query.filter(
        LoginSession.user_id == user.id, LoginSession.expires_at > _now()
    ).count()
