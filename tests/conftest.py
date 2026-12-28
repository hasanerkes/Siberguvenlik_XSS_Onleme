import pytest

from app import create_app, db


@pytest.fixture
def app():
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test",
            "SQLALCHEMY_DATABASE_URI": "sqlite://",  # bellek içi DB
            "WTF_CSRF_ENABLED": False,  # CSRF ayrı bir testte açık olarak denenir
        }
    )
    yield app
    with app.app_context():
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


def register(client, username="ali", password="guclu-sifre-2026"):
    return client.post(
        "/kayit", data={"username": username, "password": password},
        follow_redirects=True,
    )


def login(client, username="ali", password="guclu-sifre-2026"):
    return client.post(
        "/giris", data={"username": username, "password": password},
        follow_redirects=True,
    )
