import datetime
import io
import os

import pytest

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


def failing_key_write(username, public_key_pem):
    with open(os.path.join(main.app.config["UPLOAD_FOLDER"], f"{username}.pub"), "w") as f:
        f.write(public_key_pem[:20])
    raise OSError("disk full")


def test_register_key_write_failure_removes_account(app, client, rsa2048, monkeypatch):
    with monkeypatch.context() as m:
        m.setattr(main, "write_public_key", failing_key_write)
        resp = register(client, "alice", public_pem(rsa2048))
    assert b"Registration failed" in resp.data
    assert not user_exists(app, "alice")
    assert not os.path.exists(key_path(app, "alice"))
    # The username is free to retry.
    assert register(client, "alice", public_pem(rsa2048)).status_code == 302
    assert user_exists(app, "alice")


def test_register_failed_cleanup_explains_recovery(app, client, rsa2048, monkeypatch):
    def fail(*args):
        raise RuntimeError("database unavailable")

    monkeypatch.setattr(main, "write_public_key", failing_key_write)
    monkeypatch.setattr(main.db.session, "delete", fail)
    resp = register(client, "alice", public_pem(rsa2048))
    assert resp.headers["Location"].endswith("/login")
    assert user_exists(app, "alice")
    assert b"update your public key" in client.get("/login").data


def delete_account(client):
    return client.post(
        "/delete_account",
        data={"username": "alice", "password": PASSWORD, "confirm": PASSWORD},
    )


def test_delete_account_tolerates_concurrently_removed_file(
    app, client, rsa2048, monkeypatch
):
    register(client, "alice", public_pem(rsa2048))
    path = store_file(app, "bob", "alice")
    login(client, "alice")
    real_remove = os.remove

    def removed_by_someone_else(target):
        real_remove(target)
        if target == path:
            real_remove(target)  # raises FileNotFoundError

    monkeypatch.setattr(main.os, "remove", removed_by_someone_else)
    assert delete_account(client).status_code == 302
    assert not user_exists(app, "alice")


def test_delete_account_retries_after_failed_unlink(
    app, client, rsa2048, monkeypatch
):
    register(client, "alice", public_pem(rsa2048))
    path = store_file(app, "bob", "alice")
    login(client, "alice")
    real_remove = os.remove

    def fail_on_ciphertext(target):
        if target == path:
            # TESTING=True propagates this out of the request.
            raise PermissionError("cannot unlink")
        real_remove(target)

    with monkeypatch.context() as m:
        m.setattr(main.os, "remove", fail_on_ciphertext)
        with pytest.raises(PermissionError):
            delete_account(client)
    assert main.encrypted_files_col.count_documents({}) == 1
    assert user_exists(app, "alice")

    assert delete_account(client).status_code == 302
    assert not os.path.exists(path)
    assert main.encrypted_files_col.count_documents({}) == 0
    assert not user_exists(app, "alice")


def test_underscore_usernames_do_not_share_public_keys(app, client, rsa2048):
    other = public_pem(rsa_key(2048))
    register(client, "alice", public_pem(rsa2048))
    register(client, "_alice", other)
    assert client.get("/uploads/public_keys/alice.pub").data == public_pem(rsa2048)
    assert client.get("/uploads/public_keys/_alice.pub").data == other


def test_register_rejects_username_with_trailing_newline(app, client, rsa2048):
    resp = register(client, "alice\n", public_pem(rsa2048))
    assert resp.status_code == 200
    assert not user_exists(app, "alice\n")
