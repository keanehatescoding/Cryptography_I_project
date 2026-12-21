import datetime
import io
import os

import main
from conftest import PASSWORD, login, private_pem, public_pem, register, rsa_key


def key_path(app, username):
    return os.path.join(app.config["UPLOAD_FOLDER"], f"{username}.pub")


def user_exists(app, username):
    with app.app_context():
        return main.Users.query.filter_by(username=username).first() is not None


def test_register_stores_validated_public_key(app, client, rsa2048):
    resp = register(client, "alice", public_pem(rsa2048))
    assert resp.status_code == 302
    assert user_exists(app, "alice")
    with open(key_path(app, "alice"), "rb") as f:
        assert f.read() == public_pem(rsa2048)
    # The served key is what senders import.
    assert client.get("/uploads/public_keys/alice.pub").data == public_pem(rsa2048)


def test_register_rejects_private_key_and_never_publishes_it(app, client, rsa2048):
    resp = register(client, "alice", private_pem(rsa2048))
    assert resp.status_code == 200
    assert b"PRIVATE key" in resp.data
    assert not user_exists(app, "alice")
    assert not os.path.exists(key_path(app, "alice"))
    assert client.get("/uploads/public_keys/alice.pub").status_code == 404


def test_register_rejects_invalid_key(app, client):
    resp = register(client, "alice", b"not a key")
    assert resp.status_code == 200
    assert not user_exists(app, "alice")
    assert not os.path.exists(key_path(app, "alice"))


def test_register_duplicate_username_keeps_original_key(app, client, rsa2048):
    register(client, "alice", public_pem(rsa2048))
    attacker = rsa_key(2048)
    register(client, "alice", public_pem(attacker))
    with open(key_path(app, "alice"), "rb") as f:
        assert f.read() == public_pem(rsa2048)


def update_key(client, key_bytes):
    return client.post(
        "/update_public_key",
        data={
            "username": "alice",
            "password": PASSWORD,
            "confirm": PASSWORD,
            "public_key": (io.BytesIO(key_bytes), "public.pem"),
        },
        content_type="multipart/form-data",
    )


def test_update_public_key_rejects_private_key(app, client, rsa2048):
    register(client, "alice", public_pem(rsa2048))
    login(client, "alice")
    new = rsa_key(2048)
    update_key(client, private_pem(new))
    with open(key_path(app, "alice"), "rb") as f:
        assert f.read() == public_pem(rsa2048)

    update_key(client, public_pem(new))
    with open(key_path(app, "alice"), "rb") as f:
        assert f.read() == public_pem(new)


def store_file(app, sender, recipient):
    name = f"{sender}_to_{recipient}.enc"
    with open(os.path.join(app.config["ENCRYPTED_STORAGE"], name), "wb") as f:
        f.write(b"ciphertext")
    main.encrypted_files_col.insert_one(
        {
            "sender": sender,
            "recipient": recipient,
            "filename": "x",
            "stored_file": name,
            "uploaded_at": datetime.datetime.now(),
        }
    )
    return os.path.join(app.config["ENCRYPTED_STORAGE"], name)


def test_delete_account_removes_sent_and_received_files(app, client, rsa2048):
    register(client, "alice", public_pem(rsa2048))
    register(client, "bob", public_pem(rsa2048))
    register(client, "carol", public_pem(rsa2048))
    sent = store_file(app, "alice", "bob")
    received = store_file(app, "bob", "alice")
    unrelated = store_file(app, "bob", "carol")

    login(client, "alice")
    resp = client.post(
        "/delete_account",
        data={"username": "alice", "password": PASSWORD, "confirm": PASSWORD},
    )
    assert resp.status_code == 302
    assert not user_exists(app, "alice")
    assert not os.path.exists(sent)
    assert not os.path.exists(received)
    assert os.path.exists(unrelated)
    assert main.encrypted_files_col.count_documents({}) == 1
