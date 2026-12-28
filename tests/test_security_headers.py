"""Aşama 3: CSP ve HTTP güvenlik başlıkları testleri."""
import re
from pathlib import Path

import pytest

from app.security_headers import SECURITY_HEADERS

TEMPLATES = Path(__file__).resolve().parent.parent / "app" / "templates"

PAGES = ["/", "/film/1", "/ara?q=matrix", "/giris", "/kayit", "/static/style.css"]


def _csp(resp):
    """CSP başlığını {yönerge: değer} sözlüğüne çevirir."""
    raw = resp.headers["Content-Security-Policy"]
    return dict(part.strip().split(" ", 1) for part in raw.split(";"))


@pytest.mark.parametrize("path", PAGES)
def test_all_security_headers_present(client, path):
    resp = client.get(path)
    assert resp.status_code == 200
    for name, value in SECURITY_HEADERS.items():
        assert resp.headers.get(name) == value, name


@pytest.mark.parametrize("path", ["/film/9999", "/olmayan-sayfa"])
def test_headers_on_error_pages(client, path):
    # Hata sayfaları da korunmalı
    resp = client.get(path)
    assert resp.status_code == 404
    assert "Content-Security-Policy" in resp.headers


def test_csp_blocks_inline_and_eval(client):
    csp = _csp(client.get("/"))
    assert csp["default-src"] == "'none'"
    assert csp["script-src"] == "'self'"
    for directive, value in csp.items():
        assert "'unsafe-inline'" not in value, directive
        assert "'unsafe-eval'" not in value, directive
        assert "*" not in value.split(), directive  # joker kaynak yok


def test_csp_key_directives(client):
    csp = _csp(client.get("/"))
    assert csp["object-src"] == "'none'"
    assert csp["base-uri"] == "'none'"
    assert csp["frame-ancestors"] == "'none'"
    assert csp["form-action"] == "'self'"


def test_no_hsts_over_http(client):
    assert "Strict-Transport-Security" not in client.get("/").headers


def test_hsts_over_https(client):
    resp = client.get("/", base_url="https://localhost")
    assert resp.headers["Strict-Transport-Security"].startswith("max-age=")


def test_csp_report_endpoint(client, caplog):
    body = '{"csp-report": {"violated-directive": "script-src"}}'
    resp = client.post(
        "/csp-rapor", data=body, content_type="application/csp-report"
    )
    assert resp.status_code == 204
    assert "CSP ihlali" in caplog.text


def test_csp_report_log_injection(client, caplog):
    # Rapordaki satır sonu log'a sahte satır olarak düşmemeli
    client.post("/csp-rapor", data="x\nSAHTE LOG SATIRI", content_type="text/plain")
    assert "\nSAHTE LOG SATIRI" not in caplog.text


# --- Şablon denetimi: CSP ile uyumlu kalmak için inline kod olmamalı -------

def _template_sources():
    for f in TEMPLATES.rglob("*.html"):
        text = f.read_text(encoding="utf-8")
        name = f.relative_to(TEMPLATES).as_posix()
        yield name, re.sub(r"\{#.*?#\}", "", text, flags=re.S)  # Jinja yorumları hariç


def test_templates_have_no_inline_script_or_style():
    for name, text in _template_sources():
        # src'siz <script> = inline script
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", text, re.I), name
        assert not re.search(r"<style\b", text, re.I), name
        assert not re.search(r"\sstyle\s*=", text, re.I), name


def test_variables_only_in_safe_output_contexts():
    """Bağlama uygun çıktı kodlama: autoescape HTML metninde ve TIRNAKLI
    niteliklerde korur. Tırnaksız nitelik, <script>/<style> içi ve yorum
    satırı gibi bağlamlarda yetmez; şablonlarda değişken oralara konamaz."""
    for name, text in _template_sources():
        assert not re.search(r"=\s*\{\{", text), f"tırnaksız nitelik: {name}"
        assert not re.search(r"<(script|style)\b[^>]*>[^<]*\{\{", text, re.I), name
        assert not re.search(r"<!--[^>]*\{\{", text), name


def test_url_attributes_only_from_url_for():
    """href/src bağlamında kaçış yetmez (javascript: şeması kaçıştan geçer).
    Şablonlarda URL nitelikleri sadece url_for ile üretilir; kullanıcının
    linkleri nh3'ün şema izin listesinden geçer."""
    for name, text in _template_sources():
        for expr in re.findall(r"\b(?:href|src|action)=\"\{\{(.*?)\}\}", text, re.S):
            assert expr.strip().startswith("url_for("), f"{name}: {expr}"


def test_templates_have_no_inline_event_handlers():
    for name, text in _template_sources():
        assert not re.search(r"\son[a-z]+\s*=", text, re.I), name
        assert "javascript:" not in text.lower(), name
