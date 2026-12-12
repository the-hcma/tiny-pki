"""P-256 is gone from issuance, but an old P-256 store is still read and warned about (issues #224, #225).

tiny-pki cannot make a P-256 key or sign a P-256 CSR any more, so the old material these tests need is built
here with ``cryptography`` directly.
"""

# pyright: reportUnknownMemberType=false, reportUnknownVariableType=false, reportUnknownArgumentType=false

from __future__ import annotations

import datetime
import json
import warnings
from pathlib import Path
from typing import cast

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from hamcrest import assert_that, contains_string, empty, equal_to, has_length, is_, is_not
from pytest import CaptureFixture

from tiny_pki import (
    TinyPkiDeprecationWarning,
    TinyPkiError,
    check_certificate,
    generate_ca_certificate,
    generate_client_certificate,
    get_certificate_fingerprint,
    sign_client_csr,
)
from tiny_pki.cli.main import main
from tiny_pki.store import CertificateStore
from tiny_pki.tls import client_context

_NOTICE = "uses a P-256 key"
_REFUSAL = "no longer signs"


@pytest.mark.parametrize("words", [("init",), ("create", "client", "alice"), ("create", "server", "api.home")])
def test_a_new_p256_key_is_refused_even_with_the_old_opt_in(
    tmp_path: Path, capsys: CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, words: tuple[str, ...]
) -> None:
    root = tmp_path / "store"
    monkeypatch.setenv("TINY_PKI_ALLOW_DEPRECATED_KEY_TYPE", "1")
    if words != ("init",):
        _ok(root, capsys, "init", "--key-type", "ec-p384")
    code, _, err = _run(root, capsys, *words, "--key-type", "ec-p256")
    assert_that(code, is_not(equal_to(0)))
    assert_that(err, contains_string("use ec-p384 or RSA (3072 bits or more)"))
    code, _, err = _run(root, capsys, *words, "--key-type", "ec-p384", "--allow-deprecated-key-type")
    assert_that(code, is_not(equal_to(0)))
    assert_that(err, contains_string("Unknown flag --allow-deprecated-key-type"))
    store = CertificateStore(root)
    assert_that(store.has_ca(), is_(words != ("init",)))
    if words != ("init",):
        assert_that(store.list_certificates(), is_(empty()))


@pytest.mark.parametrize("kind", ["client", "server", "intermediate"])
def test_a_p256_csr_is_refused_and_nothing_is_issued(tmp_path: Path, capsys: CaptureFixture[str], kind: str) -> None:
    root = tmp_path / "store"
    _ok(root, capsys, "init", "--key-type", "ec-p384", "--path-length", "1")
    code, _, err = _run(root, capsys, "sign", kind, "device.home", "--csr", str(_csr_file(tmp_path)))
    assert_that(code, is_not(equal_to(0)))
    assert_that(err, contains_string(_REFUSAL))
    assert_that(err, contains_string("ec-p384"))
    assert_that(CertificateStore(root).list_certificates(), is_(empty()))


def test_a_refused_key_is_reported_before_any_secret_is_asked_for(
    tmp_path: Path, capsys: CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("TINY_PKI_KEY_SECRET_FILE", raising=False)
    root = tmp_path / "store"
    code, _, err = _run(root, capsys, "init", "--encrypt-key", "--key-type", "ec-p256")
    assert_that(code, is_not(equal_to(0)))
    assert_that(err, contains_string("use ec-p384 or RSA (3072 bits or more)"))

    secret = tmp_path / "secret"
    secret.write_text("a-long-enough-passphrase-for-the-test\n")
    secret.chmod(0o600)
    _ok(root, capsys, "init", "--encrypt-key", "--key-secret-file", str(secret), "--key-type", "ec-p384")
    for words in (("create", "client", "alice", "--key-type", "ec-p256"), ("sign", "client", "device", "--csr")):
        if words[0] == "sign":
            words = (*words, str(_csr_file(tmp_path)))
        code, _, err = _run(root, capsys, *words)
        assert_that(code, is_not(equal_to(0)))
        assert_that(err, contains_string("ec-p384"))
        assert_that(err, is_not(contains_string("secret")))


def test_a_p256_ca_still_issues_and_says_so_each_time(tmp_path: Path, capsys: CaptureFixture[str]) -> None:
    root = tmp_path / "store"
    _legacy_ca(root, path_length=1)
    err = _ok(root, capsys, "create", "client", "alice", "--key-type", "ec-p384")[1]
    assert_that(err, contains_string("the issuing CA uses a P-256 key"))
    assert_that(err.count(_NOTICE), equal_to(1))
    err = _ok(tmp_path / "sub", capsys, "init", "--intermediate-of", str(root), "--key-type", "ec-p384")[1]
    assert_that(err.count(_NOTICE), equal_to(1))


@pytest.mark.parametrize("words", [("create", "client", "alice"), ("sign", "client", "device", "--csr")])
def test_a_legacy_layout_p256_ca_is_warned_about_on_the_first_issuance(
    tmp_path: Path, capsys: CaptureFixture[str], words: tuple[str, ...]
) -> None:
    root = tmp_path / "store"
    _legacy_ca(root)
    for name in ("ca.crt", "ca.key", "crl.pem"):
        (root / "ca" / name).rename(root / name)
    if words[0] == "sign":
        words = (*words, str(_csr_file(tmp_path, curve=ec.SECP384R1())))
    err = _ok(root, capsys, *words)[1]
    assert_that(err, contains_string("the issuing CA uses a P-256 key"))


def test_a_p256_root_above_a_p384_intermediate_is_reported(tmp_path: Path, capsys: CaptureFixture[str]) -> None:
    root = tmp_path / "root"
    sub = tmp_path / "sub"
    _legacy_ca(root, cn="Old Root", path_length=1)
    _ok(sub, capsys, "init", "--intermediate-of", str(root), "--key-type", "ec-p384")
    notice = "the issuer Old Root uses a P-256 key"
    assert_that(_ok(sub, capsys, "list")[0], contains_string(notice))
    assert_that(_ok(sub, capsys, "list", "ca")[0], contains_string(notice))
    for words in (("list", "--json"), ("list", "ca", "--json")):
        listed = json.loads(_ok(sub, capsys, *words)[0])["warnings"]
        assert_that(listed, has_length(1))
        assert_that(listed[0], contains_string(notice))
    err = _ok(sub, capsys, "create", "client", "alice", "--key-type", "ec-p384")[1]
    assert_that(err, contains_string(notice))
    assert_that(err.count(_NOTICE), equal_to(1))


def test_a_damaged_chain_does_not_stop_the_listing(tmp_path: Path, capsys: CaptureFixture[str]) -> None:
    root = tmp_path / "root"
    sub = tmp_path / "sub"
    _ok(root, capsys, "init", "--key-type", "ec-p384", "--path-length", "1")
    _ok(sub, capsys, "init", "--intermediate-of", str(root), "--key-type", "ec-p384")
    (sub / "ca" / "chain.pem").write_bytes(b"-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n")
    out = _ok(sub, capsys, "list")[0]
    assert_that(out, contains_string("clients 0"))
    assert_that(out, contains_string("issuers were not checked for P-256"))


def test_an_existing_p256_store_is_marked_and_stays_manageable(tmp_path: Path, capsys: CaptureFixture[str]) -> None:
    root = tmp_path / "store"
    _ok(root, capsys, "init", "--key-type", "ec-p384")
    _legacy_leaf(CertificateStore(root), "old")
    _ok(root, capsys, "create", "client", "new", "--key-type", "ec-p384")
    out = _ok(root, capsys, "check")[0]
    assert_that(out.count(_NOTICE), equal_to(1))
    assert_that(out, contains_string("1 with a warning"))
    out = _ok(root, capsys, "check", "--quiet")[0]
    assert_that(out, contains_string("old"))
    assert_that(out, is_not(contains_string("new")))
    assert_that(_run(root, capsys, "check", "--strict")[0], equal_to(1))
    assert_that(_run(root, capsys, "check", "--strict", "--kind", "ca")[0], equal_to(0))
    rows = {r["name"]: r for r in json.loads(_ok(root, capsys, "check", "--json")[0])["results"]}
    assert_that(rows["old"]["warnings"], has_length(1))
    assert_that(rows["new"]["warnings"], is_(empty()))

    out = _ok(root, capsys, "list", "clients")[0]
    old_line = next(line for line in out.splitlines() if " old " in line)
    assert_that(old_line, contains_string("key=ec-p256 (deprecated)"))
    listed = {r["cn"]: r for r in json.loads(_ok(root, capsys, "list", "clients", "--json")[0])}
    assert_that(listed["old"]["key_type"], equal_to("ec-p256"))
    assert_that(listed["old"]["warnings"], has_length(1))
    assert_that(listed["new"]["warnings"], is_(empty()))
    assert_that(_ok(root, capsys, "list")[0], contains_string("old uses a P-256 key"))
    assert_that(json.loads(_ok(root, capsys, "list", "--json")[0])["warnings"], has_length(1))
    assert_that(json.loads(_ok(root, capsys, "list", "ca", "--json")[0])["key_type"], equal_to("ec-p384"))
    for command in ("show", "inspect"):
        out = _ok(root, capsys, command, "old")[0]
        assert_that(out, contains_string("key       ec-p256"))
        assert_that(out, contains_string(_NOTICE))

    _ok(root, capsys, "revoke", "old")
    _ok(root, capsys, "crl")


def test_an_invalid_p256_csr_gets_its_real_refusal(tmp_path: Path, capsys: CaptureFixture[str]) -> None:
    root = tmp_path / "store"
    _ok(root, capsys, "init", "--key-type", "ec-p384")
    csr = Path(__file__).parent / "data" / "ecdsa-sha1.csr"
    code, _, err = _run(root, capsys, "sign", "client", "device", "--csr", str(csr))
    assert_that(code, is_not(equal_to(0)))
    assert_that(err, contains_string("a CSR tiny-pki can sign"))
    assert_that(err, is_not(contains_string(_NOTICE)))


def test_the_warning_points_at_the_caller_outside_tiny_pki(tmp_path: Path) -> None:
    store = CertificateStore(tmp_path / "store")
    store.write_ca(*_legacy_ca_pems())
    with pytest.warns(TinyPkiDeprecationWarning) as through_store:
        store.issue_client("alice", key_type="ec-p384")
    ca_cert, ca_key = _legacy_ca_pems()
    with pytest.warns(TinyPkiDeprecationWarning):
        cert, key = generate_client_certificate(ca_cert, ca_key, "bob", key_type="ec-p384")
    with pytest.warns(TinyPkiDeprecationWarning) as through_tls:
        client_context(cert, key, ca_cert)
    assert_that({w.filename for w in [*through_store, *through_tls]}, equal_to({__file__}))


def test_inspecting_a_p256_csr_says_it_cannot_be_signed(tmp_path: Path, capsys: CaptureFixture[str]) -> None:
    out = _ok(tmp_path / "store", capsys, "inspect", str(_csr_file(tmp_path)))[0]
    assert_that(out, contains_string("key       ec-p256"))
    assert_that(out, contains_string(_REFUSAL))
    assert_that(out, is_not(contains_string("status    signable")))


def test_the_library_makes_no_p256_key_and_signs_no_p256_csr(tmp_path: Path) -> None:
    with pytest.raises(TinyPkiError, match=r"use ec-p384 or RSA \(3072 bits or more\)"):
        generate_ca_certificate("Old CA", key_type="ec-p256")  # type: ignore[arg-type]
    new_ca, new_key = generate_ca_certificate("CA", key_type="ec-p384")
    with pytest.raises(TinyPkiError, match=_REFUSAL):
        sign_client_csr(new_ca, new_key, _csr_file(tmp_path).read_bytes(), "device")


def test_the_library_still_warns_about_an_old_p256_ca_and_certificate() -> None:
    ca_cert, ca_key = _legacy_ca_pems()
    assert_that(check_certificate(ca_cert).warnings, has_length(1))
    with pytest.warns(TinyPkiDeprecationWarning, match="the issuing CA"):
        cert, key = generate_client_certificate(ca_cert, ca_key, "alice", key_type="ec-p384")
    new_ca, new_key = generate_ca_certificate("CA", key_type="ec-p384")
    old_cert, old_key = _legacy_leaf_pems(new_ca, new_key, "bob")
    with pytest.warns(TinyPkiDeprecationWarning, match="cert_pem"):
        client_context(old_cert, old_key, new_ca)
    with pytest.warns(TinyPkiDeprecationWarning, match="cert_pem"):
        client_context(cert, key, ca_cert)


def test_p384_is_silent() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error", TinyPkiDeprecationWarning)
        ca_cert, ca_key = generate_ca_certificate("CA", key_type="ec-p384")
        cert, key = generate_client_certificate(ca_cert, ca_key, "alice", key_type="ec-p384")
        client_context(cert, key, ca_cert)
    assert_that(check_certificate(cert).warnings, is_(empty()))


def _csr_file(tmp_path: Path, curve: ec.EllipticCurve | None = None) -> Path:
    key = ec.generate_private_key(curve or ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device.home")]))
        .sign(key, hashes.SHA384() if isinstance(key.curve, ec.SECP384R1) else hashes.SHA256())
    )
    path = tmp_path / "device.csr"
    path.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    return path


def _legacy_ca(root: Path, *, cn: str = "Old CA", path_length: int | None = 0) -> None:
    """A store whose CA is on P-256, as one made before tiny-pki stopped issuing them."""
    store = CertificateStore(root)
    store.write_ca(*_legacy_ca_pems(cn, path_length))
    store.publish_crl()


def _legacy_ca_pems(cn: str = "Old CA", path_length: int | None = 0) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
    )


def _legacy_leaf(store: CertificateStore, cn: str) -> None:
    """Record a client certificate on P-256 under the store's CA, as one issued before the removal."""
    ca_pem, ca_key_pem = store.read_ca()
    cert_pem, key_pem = _legacy_leaf_pems(ca_pem, ca_key_pem, cn)
    cert = x509.load_pem_x509_certificate(cert_pem)
    store.add_certificate(
        common_name=cn,
        kind="client",
        serial_number=cert.serial_number,
        cert_pem=cert_pem,
        key_pem=key_pem,
        not_valid_after=cert.not_valid_after_utc,
        fingerprint=get_certificate_fingerprint(cert_pem),
    )


def _legacy_leaf_pems(ca_pem: bytes, ca_key_pem: bytes, cn: str) -> tuple[bytes, bytes]:
    ca_cert = x509.load_pem_x509_certificate(ca_pem)
    ca_key = cast(ec.EllipticCurvePrivateKey, serialization.load_pem_private_key(ca_key_pem, password=None))
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA384() if isinstance(ca_key.curve, ec.SECP384R1) else hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
    )


def _ok(root: Path, capsys: CaptureFixture[str], *words: str) -> tuple[str, str]:
    code, out, err = _run(root, capsys, *words)
    assert_that(code, equal_to(0), err)
    return out, err


def _run(root: Path, capsys: CaptureFixture[str], *words: str) -> tuple[int, str, str]:
    capsys.readouterr()
    code = 0
    try:
        main(["--store", str(root), "--color", "never", *words])
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
    captured = capsys.readouterr()
    return code, captured.out, captured.err
