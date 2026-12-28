"""Sunum öncesi demo verisini hazırlar: python demo_hazirla.py

- "demo_saldirgan" adlı test kullanıcısını oluşturur (varsa şifresini sıfırlar).
- Esaretin Bedeli filmindeki yorumları silip app/demo.py'deki 8 yorumu
  (7 saldırı, 1 masum biçimlendirme) listedeki sırayla ekler.
- Baba filmindeki yorumları silip yönlendirme saldırısını ekler (CSP'nin
  engelleyemediği, nh3'ün sildiği örnek).

Yorumlar sitedeki gibi nh3 ile temizlenerek kaydedilir.

Yorum formundaki istek sınırına (dakikada 5 yorum) takılmamak için yorumlar
doğrudan veritabanına yazılır. Sadece yerel geliştirme/sunum içindir.
"""
from datetime import datetime, timedelta, timezone

from app import create_app, db
from app.demo import PAYLOADS, REDIRECT_PAYLOAD
from app.models import Comment, Movie, User
from app.sanitizer import sanitize_comment

DEMO_USER = "demo_saldirgan"
DEMO_PASSWORD = "film-sunumu-2026"  # yalnızca yerel demo hesabı
FILM = "Esaretin Bedeli"
REDIRECT_FILM = "Baba"


def fill(title, user, payloads):
    movie = Movie.query.filter_by(title=title).one()
    Comment.query.filter_by(movie_id=movie.id).delete()
    now = datetime.now(timezone.utc)
    for i, payload in enumerate(payloads):
        # Yorumlar yeniden eskiye sıralanır; ilk payload en üstte görünsün.
        db.session.add(Comment(body=payload, body_html=sanitize_comment(payload),
                               created_at=now - timedelta(minutes=i),
                               user=user, movie=movie))
    return movie.id


def main():
    app = create_app()
    with app.app_context():
        user = User.query.filter_by(username=DEMO_USER).first()
        if user is None:
            user = User(username=DEMO_USER)
            db.session.add(user)
        user.set_password(DEMO_PASSWORD)

        film_id = fill(FILM, user, [p for _, p in PAYLOADS])
        redirect_id = fill(REDIRECT_FILM, user, [REDIRECT_PAYLOAD])
        db.session.commit()
        print(f"Hazır: {DEMO_USER} kullanıcısı.")
        print(f"  Film {film_id} ({FILM}): {len(PAYLOADS)} demo yorumu")
        print(f"  Film {redirect_id} ({REDIRECT_FILM}): yönlendirme saldırısı")


if __name__ == "__main__":
    main()
