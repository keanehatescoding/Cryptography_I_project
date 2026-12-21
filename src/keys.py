"""Validation for user-supplied RSA public keys.

Uploaded keys are written to disk and served unauthenticated at
``/uploads/public_keys/<username>.pub``, where senders' browsers import them
with ``crypto.subtle.importKey("spki", ..., {name: "RSA-OAEP"})``. Anything
stored there must therefore be a genuine RSA public key -- and never a private
key, which users can easily upload by mistake since both are ``.pem`` files.
"""

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

MIN_RSA_KEY_BITS = 2048


class InvalidPublicKey(ValueError):
    """Raised when an uploaded public key is unusable or unsafe to publish."""


def validate_public_key_pem(data: bytes, max_size: int) -> str:
    """Validate an uploaded RSA public key and return it as SPKI PEM.

    The key is re-serialized as SubjectPublicKeyInfo PEM, the format the
    browser-side Web Crypto code imports, so PKCS#1 ``RSA PUBLIC KEY`` uploads
    also work. Raises :class:`InvalidPublicKey` with a user-facing message.
    """
    if not data:
        raise InvalidPublicKey("Public key file is empty.")
    if len(data) > max_size:
        raise InvalidPublicKey("Public key file is too large.")

    if b"PRIVATE KEY" in data:
        raise InvalidPublicKey(
            "This looks like a PRIVATE key. Never upload your private key; "
            "upload the public key (openssl rsa -in private.pem -pubout)."
        )

    try:
        key = serialization.load_pem_public_key(data)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise InvalidPublicKey(
            "Public key must be a PEM-encoded RSA public key."
        ) from exc

    if not isinstance(key, rsa.RSAPublicKey):
        raise InvalidPublicKey("Public key must be an RSA key (RSA-OAEP is used).")
    if key.key_size < MIN_RSA_KEY_BITS:
        raise InvalidPublicKey(
            f"RSA public key must be at least {MIN_RSA_KEY_BITS} bits."
        )

    return key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
