"""Örnek film verisi (eksik filmler veritabanına eklenir)."""
import os
from functools import lru_cache

from flask import current_app

from . import db
from .models import Movie

# (başlık, yıl, yönetmen, açıklama, afiş dosya adı, türler, süre dk)
FILMS = [
    ("Esaretin Bedeli", 1994, "Frank Darabont",
     "Haksız yere hapse giren bir bankacının umut dolu hikâyesi.",
     "esaretin-bedeli", ["Dram"], 142),
    ("Baba", 1972, "Francis Ford Coppola",
     "Corleone mafya ailesinin güç ve sadakat destanı.",
     "baba", ["Suç", "Dram"], 175),
    ("Kara Şövalye", 2008, "Christopher Nolan",
     "Batman, Gotham'ı kaosa sürükleyen Joker'e karşı.",
     "kara-sovalye", ["Aksiyon", "Suç", "Dram"], 152),
    ("Başlangıç", 2010, "Christopher Nolan",
     "Rüyaların içine girip fikir çalan bir ekibin son işi.",
     "baslangic", ["Aksiyon", "Bilim Kurgu"], 148),
    ("Matrix", 1999, "Lana & Lilly Wachowski",
     "Bir hacker, gerçekliğin bir simülasyon olduğunu keşfeder.",
     "matrix", ["Aksiyon", "Bilim Kurgu"], 136),
    ("Yıldızlararası", 2014, "Christopher Nolan",
     "İnsanlığı kurtarmak için solucan deliğinden geçen kâşifler.",
     "yildizlararasi", ["Macera", "Dram", "Bilim Kurgu"], 169),
    ("Ruhların Kaçışı", 2001, "Hayao Miyazaki",
     "Gizemli bir ruhlar dünyasına düşen küçük bir kızın macerası.",
     "ruhlarin-kacisi", ["Animasyon", "Fantastik"], 125),
    ("Parazit", 2019, "Bong Joon-ho",
     "Yoksul bir ailenin zengin bir aileye sızma planı.",
     "parazit", ["Gerilim", "Dram"], 132),
    ("Forrest Gump", 1994, "Robert Zemeckis",
     "Saf kalpli bir adamın, Amerikan tarihinin dönüm noktalarına tanıklık eden hayatı.",
     "forrest-gump", ["Dram", "Romantik"], 142),
    ("Dövüş Kulübü", 1999, "David Fincher",
     "Uykusuzluk çeken bir ofis çalışanı ile karizmatik bir sabun satıcısının yeraltı kulübü.",
     "dovus-kulubu", ["Dram"], 139),
    ("Yüzüklerin Efendisi: Kralın Dönüşü", 2003, "Peter Jackson",
     "Orta Dünya'nın kaderini belirleyecek son savaş ve Hüküm Dağı'na yolculuk.",
     "kralin-donusu", ["Macera", "Fantastik"], 201),
    ("Ucuz Roman", 1994, "Quentin Tarantino",
     "Los Angeles yeraltı dünyasında iç içe geçen şiddet ve kurtuluş hikâyeleri.",
     "ucuz-roman", ["Suç", "Dram"], 154),
    ("Kuzuların Sessizliği", 1991, "Jonathan Demme",
     "Genç bir FBI ajanı, bir seri katili yakalamak için yamyam bir psikiyatristten yardım ister.",
     "kuzularin-sessizligi", ["Gerilim", "Suç"], 118),
    ("Schindler'in Listesi", 1993, "Steven Spielberg",
     "Bir iş insanının, Holokost sırasında binden fazla Yahudi'nin hayatını kurtarışı.",
     "schindlerin-listesi", ["Biyografi", "Dram", "Tarih"], 195),
    ("Gladyatör", 2000, "Ridley Scott",
     "İhanete uğrayan bir Romalı general, intikam için arenada savaşır.",
     "gladyator", ["Aksiyon", "Dram"], 155),
    ("Yeşil Yol", 1999, "Frank Darabont",
     "Bir idam koğuşu gardiyanı, mucizevi bir yeteneği olan mahkûmla tanışır.",
     "yesil-yol", ["Dram", "Fantastik"], 189),
    ("Er Ryan'ı Kurtarmak", 1998, "Steven Spielberg",
     "Normandiya çıkarmasının ardından bir askeri eve döndürmek için düşman hatlarına giren birlik.",
     "er-ryan", ["Savaş", "Dram"], 169),
    ("Prestij", 2006, "Christopher Nolan",
     "İki rakip sihirbazın, tehlikeli bir takıntıya dönüşen kusursuz illüzyon yarışı.",
     "prestij", ["Gizem", "Gerilim"], 130),
    ("Whiplash", 2014, "Damien Chazelle",
     "Hırslı genç bir davulcu ile acımasız eğitmeni arasındaki mükemmellik savaşı.",
     "whiplash", ["Dram", "Müzik"], 106),
    ("Joker", 2019, "Todd Phillips",
     "Toplum tarafından dışlanan başarısız bir komedyenin karanlığa sürüklenişi.",
     "joker", ["Suç", "Dram", "Gerilim"], 122),
    ("Kış Uykusu", 2014, "Nuri Bilge Ceylan",
     "Kapadokya'da bir otel işleten emekli oyuncunun çevresiyle hesaplaşması.",
     "kis-uykusu", ["Dram"], 196),
]

# Arayüz bilgileri başlığa göre tutulur (veritabanı şeması değişmez).
# Afişler app/static/posters/ altında, sitenin kendi dosyalarıdır;
# CSP img-src 'self' kuralı bu yüzden bozulmaz.
MOVIE_META = {f[0]: (f[4], f[5], f[6]) for f in FILMS}
POSTER_EXTS = (".jpg", ".png", ".svg")


@lru_cache(maxsize=None)
def _poster_path(static_folder, slug):
    for ext in POSTER_EXTS:
        if os.path.exists(os.path.join(static_folder, "posters", slug + ext)):
            return f"posters/{slug}{ext}"
    return "posters/placeholder.svg"


def movie_meta(movie):
    """Şablonlar için afiş yolu, türler ve süre bilgisini döndürür."""
    slug, genres, runtime = MOVIE_META.get(movie.title, (None, [], None))
    return {
        "poster": _poster_path(current_app.static_folder, slug) if slug else "posters/placeholder.svg",
        "genres": genres,
        "runtime": f"{runtime // 60}s {runtime % 60}dk" if runtime else None,
    }


def seed_movies():
    # Var olan filmlere dokunulmaz (id'ler ve yorumlar korunur); sadece
    # listede olup veritabanında olmayan filmler eklenir.
    existing = {title for (title,) in db.session.query(Movie.title)}
    added = False
    for title, year, director, description, *_ in FILMS:
        if title not in existing:
            db.session.add(
                Movie(title=title, year=year, director=director, description=description)
            )
            added = True
    if added:
        db.session.commit()
