"""Internal helpers for generating RSA and ECDSA P-384 private keys, and loading and signing with those and P-256."""

from __future__ import annotations

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from tiny_pki._deprecated import removed_type_hint
from tiny_pki.constants import ALLOWED_KEY_SIZES, KEY_TYPES
from tiny_pki.errors import TinyPkiError

PrivateKey = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey

# The curves new keys are made on, by key_type name.
EC_CURVES: dict[str, type[ec.EllipticCurve]] = {"ec-p384": ec.SECP384R1}

# The curves that can still be read, so an old P-256 store can be listed, revoked and have its CRL published.
_READABLE_EC_CURVES: dict[str, type[ec.EllipticCurve]] = {"ec-p256": ec.SECP256R1, **EC_CURVES}


def ec_key_type(curve: ec.EllipticCurve) -> str | None:
    """The key_type name of a readable curve (P-256 too, though no new key is made on it), else ``None``."""
    return next((name for name, readable in _READABLE_EC_CURVES.items() if isinstance(curve, readable)), None)


def generate_private_key(params: int | type[ec.EllipticCurve]) -> PrivateKey:
    """Generate the key :func:`require_key_params` resolved: RSA of that size, or a key on that curve."""
    if isinstance(params, int):
        return rsa.generate_private_key(public_exponent=65537, key_size=params)
    return ec.generate_private_key(params())


def signature_hash(key: PrivateKey) -> hashes.SHA256 | hashes.SHA384:
    """The hash to sign with: SHA-384 for a P-384 key, so the hash is as strong as the curve; otherwise SHA-256."""
    if isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP384R1):
        return hashes.SHA384()
    return hashes.SHA256()


def load_private_key(key_pem: bytes) -> PrivateKey:
    """Load an unencrypted RSA or ECDSA (P-256, P-384) private key from PEM bytes.

    Raises:
        TinyPkiError: If the PEM is not an unencrypted RSA, P-256 or P-384 private key
            (including when cryptography raises ``TypeError`` for an
            encrypted key with ``password=None``).
    """
    try:
        key = serialization.load_pem_private_key(key_pem, password=None)
    except TypeError as exc:
        raise TinyPkiError(
            "Expected an unencrypted PEM private key; got an encrypted key "
            f"(password was not given but private key is encrypted): {exc}"
        ) from exc
    if isinstance(key, rsa.RSAPrivateKey):
        return key
    if isinstance(key, ec.EllipticCurvePrivateKey) and ec_key_type(key.curve):
        return key
    raise TinyPkiError(f"Expected an RSA or ECDSA P-256/P-384 private key, got {_describe(key)}")


def load_ca_private_key(ca_cert: x509.Certificate, ca_key_pem: bytes) -> PrivateKey:
    """Load the CA key with :func:`load_private_key` and require it to match ``ca_cert``.

    Raises:
        TinyPkiError: If the key cannot be loaded or belongs to a different certificate.
    """
    key = load_private_key(ca_key_pem)
    spki = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    if key.public_key().public_bytes(*spki) != ca_cert.public_key().public_bytes(*spki):
        raise TinyPkiError("Expected the CA private key to match the CA certificate's public key")
    return key


def require_key_params(key_type: object, key_size: object, *, default_size: int) -> int | type[ec.EllipticCurve]:
    """Validate ``key_type`` / ``key_size`` and return the RSA size to use, or the curve for an EC type."""
    if key_type not in KEY_TYPES:
        raise TinyPkiError(f"Expected key_type in {KEY_TYPES}, got {key_type!r}{removed_type_hint(key_type)}")
    if key_type in EC_CURVES:
        if key_size is not None:
            raise TinyPkiError(
                f"Expected no key_size with key_type {key_type!r} (an EC curve has a fixed size), got {key_size}"
            )
        return EC_CURVES[key_type]
    size = default_size if key_size is None else key_size
    if isinstance(size, bool) or not isinstance(size, int) or size not in ALLOWED_KEY_SIZES:
        raise TinyPkiError(f"Expected key_size in {ALLOWED_KEY_SIZES}, got {size!r}")
    return size


def _describe(key: object) -> str:
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return f"an EC key on {key.curve.name}"
    return type(key).__name__
