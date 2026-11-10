"""Örnek film verisi (veritabanı boşsa eklenir)."""
from . import db
from .models import Movie

MOVIES = [
    ("Esaretin Bedeli", 1994, "Frank Darabont",
     "Haksız yere hapse giren bir bankacının umut dolu hikâyesi."),
    ("Baba", 1972, "Francis Ford Coppola",
     "Corleone mafya ailesinin güç ve sadakat destanı."),
    ("Kara Şövalye", 2008, "Christopher Nolan",
     "Batman, Gotham'ı kaosa sürükleyen Joker'e karşı."),
    ("Başlangıç", 2010, "Christopher Nolan",
     "Rüyaların içine girip fikir çalan bir ekibin son işi."),
    ("Matrix", 1999, "Lana & Lilly Wachowski",
     "Bir hacker, gerçekliğin bir simülasyon olduğunu keşfeder."),
    ("Yıldızlararası", 2014, "Christopher Nolan",
     "İnsanlığı kurtarmak için solucan deliğinden geçen kâşifler."),
    ("Ruhların Kaçışı", 2001, "Hayao Miyazaki",
     "Gizemli bir ruhlar dünyasına düşen küçük bir kızın macerası."),
    ("Parazit", 2019, "Bong Joon-ho",
     "Yoksul bir ailenin zengin bir aileye sızma planı."),
]


def seed_movies():
    if Movie.query.first() is not None:
        return
    for title, year, director, description in MOVIES:
        db.session.add(
            Movie(title=title, year=year, director=director, description=description)
        )
    db.session.commit()
