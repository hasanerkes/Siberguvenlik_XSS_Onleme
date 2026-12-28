"""Hata sayfaları.

GÜVENLİK: Hata sayfaları teknik ayrıntı (yığın izi, sürüm, dosya yolu)
göstermez ve kullanıcı girdisini geri yazmaz. Güvenlik başlıkları bu
sayfalara da eklenir (security_headers.py).
"""
from flask import render_template
from flask_wtf.csrf import CSRFError

from . import db

MESSAGES = {
    400: ("Geçersiz istek", "İstek işlenemedi. Lütfen sayfayı yenileyip tekrar deneyin."),
    404: ("Sayfa bulunamadı", "Aradığınız sayfa yok ya da kaldırılmış."),
    405: ("İzin verilmeyen yöntem", "Bu adres bu şekilde açılamaz."),
    413: ("İstek çok büyük", "Gönderdiğiniz veri izin verilen boyutu aşıyor."),
    500: ("Sunucu hatası", "Beklenmeyen bir hata oluştu. Lütfen daha sonra tekrar deneyin."),
}


def _page(code, title, message):
    return render_template("error.html", code=code, title=title, message=message), code


def init_error_pages(app):
    def make_handler(code):
        def handler(_error):
            if code == 500:
                db.session.rollback()
            return _page(code, *MESSAGES[code])
        return handler

    for code in MESSAGES:
        app.register_error_handler(code, make_handler(code))

    @app.errorhandler(CSRFError)
    def csrf_error(_error):
        return _page(400, "Form doğrulanamadı",
                     "Güvenlik anahtarının süresi dolmuş olabilir. Sayfayı yenileyip tekrar deneyin.")
