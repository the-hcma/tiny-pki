"""Deprecated key types: what they are and what to say about them.

P-256 (``ec-p256``) keys are still read, listed, revoked and covered by CRLs, so
that an existing store can be found and replaced. No new ones are made, and a P-256 CSR is not signed.
"""

from __future__ import annotations

import os
import warnings

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec

from tiny_pki.errors import TinyPkiDeprecationWarning

_PACKAGE_DIR = os.path.dirname(__file__) + os.sep
P256_KEY_TYPE = "ec-p256"
P256_REPLACEMENT = "use ec-p384 or RSA (3072 bits or more) instead"


def p256_notice(subject: str) -> str:
    """The one wording for "``subject`` is on P-256"."""
    return f"{subject} uses a P-256 key ({P256_KEY_TYPE}), which is deprecated; {P256_REPLACEMENT}"


def removed_type_hint(key_type: object) -> str:
    """What to add after the allowed list when the rejected type is P-256, which is no longer issued."""
    return f" ({P256_REPLACEMENT}; P-256 is no longer issued)" if key_type == P256_KEY_TYPE else ""


def uses_p256(holder: x509.Certificate | x509.CertificateSigningRequest) -> bool:
    """Whether a certificate or CSR carries a P-256 public key (``False`` for one that cannot be read)."""
    try:
        key = holder.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return False
    return isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)


def warn_if_p256(holder: x509.Certificate | x509.CertificateSigningRequest, subject: str) -> None:
    """Emit a ``TinyPkiDeprecationWarning`` attributed to the first caller outside tiny-pki."""
    if uses_p256(holder):
        warnings.warn(p256_notice(subject), TinyPkiDeprecationWarning, skip_file_prefixes=(_PACKAGE_DIR,))
