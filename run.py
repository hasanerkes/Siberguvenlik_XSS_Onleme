"""Uygulamayı başlatır: python run.py"""
import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    # GÜVENLİK: Debug modu varsayılan olarak kapalı (debugger uzaktan kod
    # çalıştırmaya izin verir). Sadece FLASK_DEBUG=1 ile açılır.
    # Sunucu sadece yerel makineden erişilebilir (127.0.0.1).
    app.run(host="127.0.0.1", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")
