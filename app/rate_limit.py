"""İstek sınırlama (rate limiting) ve kaba kuvvet (brute force) koruması.

GÜVENLİK: Sınır olmadan bir saldırgan giriş formunu saniyede yüzlerce kez
deneyerek şifre tahmin edebilir (brute force / credential stuffing), kayıt
ve yorum formlarını da spam ile doldurabilir.

Kayan pencere (sliding window) yöntemi: her anahtar (ör. "giris-ip:1.2.3.4")
için son N saniyedeki olay zamanları tutulur; sayı sınırı aşarsa istek
reddedilir.

Bilinen sınırlar (ders projesi için bilinçli tercih):
  - Sayaçlar bellekte tutulur; sunucu yeniden başlayınca sıfırlanır ve birden
    fazla işlem (worker) arasında paylaşılmaz. Yayında Redis gibi ortak bir
    depo (ör. Flask-Limiter + Redis) kullanılmalıdır.
  - IP adresi request.remote_addr'dan alınır. Bir reverse proxy arkasında
    tüm istekler aynı IP'den geliyormuş gibi görünür; o durumda Werkzeug
    ProxyFix doğru yapılandırılmalıdır.
"""
import math
import threading
import time
from collections import defaultdict, deque


class RateLimiter:
    def __init__(self, clock=time.monotonic):
        self._events = defaultdict(deque)
        self._lock = threading.Lock()
        self._clock = clock

    def _prune(self, q, window, now):
        while q and q[0] <= now - window:
            q.popleft()

    def hit(self, key, limit, window):
        """Bir olay kaydeder. Sınır aşıldıysa False döner (olay kaydedilmez)."""
        now = self._clock()
        with self._lock:
            q = self._events[key]
            self._prune(q, window, now)
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    def is_blocked(self, key, limit, window):
        """Olay kaydetmeden, sınırın dolup dolmadığını kontrol eder."""
        now = self._clock()
        with self._lock:
            q = self._events.get(key)
            if not q:
                return False
            self._prune(q, window, now)
            return len(q) >= limit

    def retry_after(self, key, window):
        """Engelin kaç saniye sonra kalkacağı (kullanıcıya bilgi için)."""
        now = self._clock()
        with self._lock:
            q = self._events.get(key)
            if not q:
                return 0
            return max(0, math.ceil(q[0] + window - now))

    def reset(self, key):
        with self._lock:
            self._events.pop(key, None)


def init_rate_limiter(app):
    # Her uygulama örneğinin kendi sayacı olur (testler birbirini etkilemez).
    app.extensions["rate_limiter"] = RateLimiter()
