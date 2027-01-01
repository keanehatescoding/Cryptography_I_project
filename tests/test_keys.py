import pytest
from cryptography.hazmat.primitives import serialization

from conftest import ec_public_pem, private_pem, public_pem, rsa_key
from keys import InvalidPublicKey, validate_public_key_pem

MAX = 10 * 1024


def test_accepts_spki_rsa_public_key(rsa2048):
    pem = public_pem(rsa2048)
    assert validate_public_key_pem(pem, MAX) == pem.decode()


def test_normalizes_pkcs1_public_key_to_spki(rsa2048):
    pkcs1 = public_pem(rsa2048, serialization.PublicFormat.PKCS1)
    out = validate_public_key_pem(pkcs1, MAX)
    assert out.startswith("-----BEGIN PUBLIC KEY-----")
    assert out == public_pem(rsa2048).decode()


def test_rejects_private_key(rsa2048):
    with pytest.raises(InvalidPublicKey, match="PRIVATE key"):
        validate_public_key_pem(private_pem(rsa2048), MAX)


def test_rejects_private_key_concatenated_with_public(rsa2048):
    data = public_pem(rsa2048) + private_pem(rsa2048)
    with pytest.raises(InvalidPublicKey, match="PRIVATE key"):
        validate_public_key_pem(data, MAX)


@pytest.mark.parametrize(
    "data",
    [b"", b"hello", b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"],
)
def test_rejects_garbage(data):
    with pytest.raises(InvalidPublicKey):
        validate_public_key_pem(data, MAX)


def test_rejects_non_rsa_key():
    with pytest.raises(InvalidPublicKey, match="RSA"):
        validate_public_key_pem(ec_public_pem(), MAX)


def test_rejects_weak_rsa_key():
    with pytest.raises(InvalidPublicKey, match="2048"):
        validate_public_key_pem(public_pem(rsa_key(1024)), MAX)


def test_rejects_oversized_upload(rsa2048):
    with pytest.raises(InvalidPublicKey, match="too large"):
        validate_public_key_pem(public_pem(rsa2048), 100)
