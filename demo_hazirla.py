"""Sunum öncesi demo verisini hazırlar: python demo_hazirla.py

- "demo_saldirgan" adlı test kullanıcısını oluşturur (varsa şifresini sıfırlar).
- Esaretin Bedeli filmindeki yorumları silip app/demo.py'deki 8 saldırı
  yorumunu ekler. Yorumlar sitedeki gibi nh3 ile temizlenerek kaydedilir.

Yorum formundaki istek sınırına (dakikada 5 yorum) takılmamak için yorumlar
doğrudan veritabanına yazılır. Sadece yerel geliştirme/sunum içindir.
"""
from app import create_app, db
from app.demo import PAYLOADS
from app.models import Comment, Movie, User
from app.sanitizer import sanitize_comment

DEMO_USER = "demo_saldirgan"
DEMO_PASSWORD = "film-sunumu-2026"  # yalnızca yerel demo hesabı
FILM = "Esaretin Bedeli"


def main():
    app = create_app()
    with app.app_context():
        user = User.query.filter_by(username=DEMO_USER).first()
        if user is None:
            user = User(username=DEMO_USER)
            db.session.add(user)
        user.set_password(DEMO_PASSWORD)

        movie = Movie.query.filter_by(title=FILM).one()
        Comment.query.filter_by(movie_id=movie.id).delete()
        for _, payload in PAYLOADS:
            db.session.add(Comment(body=payload, body_html=sanitize_comment(payload),
                                   user=user, movie=movie))
        db.session.commit()
        print(f"Hazır: {DEMO_USER} kullanıcısı, '{FILM}' (film {movie.id}) sayfasında "
              f"{len(PAYLOADS)} saldırı yorumu.")


if __name__ == "__main__":
    main()
