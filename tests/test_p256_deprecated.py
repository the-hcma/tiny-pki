"""P-256 is deprecated: warned about wherever it appears, new ones only on request (issues #224, #225)."""

# pyright: reportUnknownMemberType=false, reportUnknownVariableType=false, reportUnknownArgumentType=false

from __future__ import annotations

import json
import warnings
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from hamcrest import assert_that, contains_string, empty, equal_to, has_length, is_, is_not
from pytest import CaptureFixture

from tiny_pki import (
    KeyType,
    TinyPkiDeprecationWarning,
    check_certificate,
    generate_ca_certificate,
    generate_client_certificate,
    sign_client_csr,
)
from tiny_pki.cli.main import main
from tiny_pki.store import CertificateStore
from tiny_pki.tls import client_context

_ALLOW = "--allow-deprecated-key-type"
_ENV = "TINY_PKI_ALLOW_DEPRECATED_KEY_TYPE"
_NOTICE = "uses a P-256 key"


@pytest.fixture(autouse=True)
def _no_opt_in_from_the_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(_ENV, raising=False)


@pytest.mark.parametrize("words", [("init",), ("create", "client", "alice"), ("create", "server", "api.home")])
def test_a_new_p256_key_is_refused_without_the_opt_in(
    tmp_path: Path, capsys: CaptureFixture[str], words: tuple[str, ...]
) -> None:
    root = tmp_path / "store"
    if words != ("init",):
        _ok(root, capsys, "init", "--key-type", "ec-p384")
    code, _, err = _run(root, capsys, *words, "--key-type", "ec-p256")
    assert_that(code, is_not(equal_to(0)))
    assert_that(err, contains_string(_ALLOW))
    assert_that(err, contains_string("ec-p384"))
    store = CertificateStore(root)
    assert_that(store.has_ca(), is_(words != ("init",)))
    if words != ("init",):
        assert_that(store.list_certificates(), is_(empty()))


@pytest.mark.parametrize("kind", ["client", "server", "intermediate"])
def test_a_p256_csr_is_signed_only_with_the_opt_in(tmp_path: Path, capsys: CaptureFixture[str], kind: str) -> None:
    root = tmp_path / "store"
    _ok(root, capsys, "init", "--key-type", "ec-p384", "--path-length", "1")
    csr = _csr_file(tmp_path)
    words = ("sign", kind, "device.home", "--csr", str(csr))
    code, _, err = _run(root, capsys, *words)
    assert_that(code, is_not(equal_to(0)))
    assert_that(err, contains_string(_ALLOW))
    assert_that(CertificateStore(root).list_certificates(), is_(empty()))

    err = _ok(root, capsys, *words, _ALLOW)[1]
    assert_that(err.count(_NOTICE), equal_to(1))
    assert_that(CertificateStore(root).list_certificates(), has_length(1))


def test_the_environment_variable_is_an_opt_in_and_the_warning_still_shows(
    tmp_path: Path, capsys: CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "store"
    monkeypatch.setenv(_ENV, "0")
    assert_that(_run(root, capsys, "init", "--key-type", "ec-p256")[0], is_not(equal_to(0)))
    monkeypatch.setenv(_ENV, "1")
    err = _ok(root, capsys, "init", "--key-type", "ec-p256")[1]
    assert_that(err.count(_NOTICE), equal_to(1))


def test_a_p256_ca_still_issues_and_says_so_each_time(tmp_path: Path, capsys: CaptureFixture[str]) -> None:
    root = tmp_path / "store"
    _ok(root, capsys, "init", "--key-type", "ec-p256", "--path-length", "1", _ALLOW)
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
    _ok(root, capsys, "init", "--key-type", "ec-p256", _ALLOW)
    for name in ("ca.crt", "ca.key", "crl.pem"):
        (root / "ca" / name).rename(root / name)
    if words[0] == "sign":
        words = (*words, str(_csr_file(tmp_path)), _ALLOW)
    err = _ok(root, capsys, *words)[1]
    assert_that(err, contains_string("the issuing CA uses a P-256 key"))


def test_a_p256_root_above_a_p384_intermediate_is_reported(tmp_path: Path, capsys: CaptureFixture[str]) -> None:
    root = tmp_path / "root"
    sub = tmp_path / "sub"
    _ok(root, capsys, "init", "--cn", "Old Root", "--key-type", "ec-p256", "--path-length", "1", _ALLOW)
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
    _ok(root, capsys, "create", "client", "old", "--key-type", "ec-p256", _ALLOW)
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
    assert_that(err, is_not(contains_string(_ALLOW)))
    assert_that(err, is_not(contains_string(_NOTICE)))


def test_the_warning_points_at_the_caller_outside_tiny_pki(tmp_path: Path) -> None:
    store = CertificateStore(tmp_path / "store")
    store.write_ca(*_quiet_ca("ec-p384"))
    with pytest.warns(TinyPkiDeprecationWarning) as through_store:
        store.issue_client("alice", key_type="ec-p256")
    with pytest.warns(TinyPkiDeprecationWarning):
        cert, key = generate_client_certificate(*_quiet_ca("ec-p384"), "bob", key_type="ec-p256")
    with pytest.warns(TinyPkiDeprecationWarning) as through_tls:
        client_context(cert, key, _quiet_ca("ec-p384")[0])
    assert_that({w.filename for w in [*through_store, *through_tls]}, equal_to({__file__}))


def test_inspecting_a_p256_csr_warns_and_still_calls_it_signable(tmp_path: Path, capsys: CaptureFixture[str]) -> None:
    out = _ok(tmp_path / "store", capsys, "inspect", str(_csr_file(tmp_path)))[0]
    assert_that(out, contains_string(_NOTICE))
    assert_that(out, contains_string(_ALLOW))
    assert_that(out, contains_string("status    signable"))


def test_the_library_warns_but_does_not_refuse(tmp_path: Path) -> None:
    with pytest.warns(TinyPkiDeprecationWarning, match="this CA"):
        ca_cert, ca_key = generate_ca_certificate("Old CA", key_type="ec-p256")
    assert_that(check_certificate(ca_cert).warnings, has_length(1))
    with pytest.warns(TinyPkiDeprecationWarning, match="the issuing CA"):
        generate_client_certificate(ca_cert, ca_key, "alice", key_type="ec-p384")

    new_ca, new_key = _quiet_ca("ec-p384")
    with pytest.warns(TinyPkiDeprecationWarning, match="the CSR"):
        sign_client_csr(new_ca, new_key, _csr_file(tmp_path).read_bytes(), "device")
    with pytest.warns(TinyPkiDeprecationWarning, match="this certificate"):
        cert, key = generate_client_certificate(new_ca, new_key, "bob", key_type="ec-p256")
    with pytest.warns(TinyPkiDeprecationWarning, match="cert_pem"):
        client_context(cert, key, new_ca)


def test_p384_is_silent() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error", TinyPkiDeprecationWarning)
        ca_cert, ca_key = _quiet_ca("ec-p384")
        cert, key = generate_client_certificate(ca_cert, ca_key, "alice", key_type="ec-p384")
        client_context(cert, key, ca_cert)
    assert_that(check_certificate(cert).warnings, is_(empty()))


def _csr_file(tmp_path: Path) -> Path:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device.home")]))
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / "p256.csr"
    path.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    return path


def _ok(root: Path, capsys: CaptureFixture[str], *words: str) -> tuple[str, str]:
    code, out, err = _run(root, capsys, *words)
    assert_that(code, equal_to(0), err)
    return out, err


def _quiet_ca(key_type: KeyType) -> tuple[bytes, bytes]:
    return generate_ca_certificate("CA", key_type=key_type)


def _run(root: Path, capsys: CaptureFixture[str], *words: str) -> tuple[int, str, str]:
    capsys.readouterr()
    code = 0
    try:
        main(["--store", str(root), "--color", "never", *words])
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
    captured = capsys.readouterr()
    return code, captured.out, captured.err
