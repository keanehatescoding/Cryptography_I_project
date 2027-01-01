import io
import os
import sys
import tempfile
from pathlib import Path

import mongomock
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

# main.py reads these at import time and joins the DB URI onto the repo root,
# so point it at a throwaway directory via a relative path.
_TMP = Path(tempfile.mkdtemp(prefix="crypto1-tests-"))
os.environ.setdefault("SECRET_KEY", "test-secret")
os.environ["SQLALCHEMY_DATABASE_URI"] = os.path.relpath(_TMP / "users.db", ROOT)

import main  # noqa: E402

PASSWORD = "Str0ng!Pass"


def rsa_key(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def public_pem(key, fmt=serialization.PublicFormat.SubjectPublicKeyInfo):
    return key.public_key().public_bytes(serialization.Encoding.PEM, fmt)


def private_pem(key):
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def ec_public_pem():
    return public_pem(ec.generate_private_key(ec.SECP256R1()))


@pytest.fixture(scope="session")
def rsa2048():
    return rsa_key(2048)


@pytest.fixture
def app(tmp_path, monkeypatch):
    app = main.app
    app.config.update(
        TESTING=True,
        WTF_CSRF_ENABLED=False,
        RATELIMIT_ENABLED=False,
        UPLOAD_FOLDER=str(tmp_path / "uploads"),
        ENCRYPTED_STORAGE=str(tmp_path / "encrypted"),
    )
    main.limiter.enabled = False
    Path(app.config["UPLOAD_FOLDER"]).mkdir()
    Path(app.config["ENCRYPTED_STORAGE"]).mkdir()

    mongo = mongomock.MongoClient().file_db
    monkeypatch.setattr(main, "encrypted_files_col", mongo.encrypted_files)
    monkeypatch.setattr(main, "aes_keys_col", mongo.aes_keys)

    with app.app_context():
        main.db.drop_all()
        main.db.create_all()
    yield app


@pytest.fixture
def client(app):
    return app.test_client()


def register(client, username, key_bytes, filename="public.pem"):
    return client.post(
        "/register",
        data={
            "username": username,
            "password": PASSWORD,
            "confirm": PASSWORD,
            "public_key": (io.BytesIO(key_bytes), filename),
        },
        content_type="multipart/form-data",
    )


def login(client, username):
    return client.post("/login", data={"username": username, "password": PASSWORD})
