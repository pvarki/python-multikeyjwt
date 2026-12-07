"""Test the key generation helper"""

import logging
from pathlib import Path
import uuid

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from multikeyjwt import Issuer, Verifier
from multikeyjwt.config import Secret
from multikeyjwt.keygen import generate_keypair

LOGGER = logging.getLogger(__name__)

KTYPES = ("RSA", "SECP256R1")


def test_keygen_default(tmp_path: Path) -> None:
    """Generate an RSA-4096 keypair when no key type or size is passed."""
    _, genpub = generate_keypair(tmp_path / "default.key", None)
    (pubkey,) = Verifier(pubkeypath=genpub).pubkeys
    assert isinstance(pubkey, rsa.RSAPublicKey)
    assert pubkey.key_size == 4096


@pytest.mark.parametrize("ktype", KTYPES)
def test_keygen(nice_tmpdir: str, ktype: str, caplog: pytest.LogCaptureFixture) -> None:
    """Test we can generate workable keys"""
    keypath = Path(nice_tmpdir) / Path("gentest.key")
    password = str(uuid.uuid4())
    # use smaller keys in tests for speed
    genkey, genpub = generate_keypair(keypath, password, ktype=ktype, ksize=1024)

    issuer = Issuer(privkeypath=genkey, keypasswd=Secret(password))
    verifier = Verifier(pubkeypath=genpub)

    token = issuer.issue({"sub": "genkeytest"})
    parsed = verifier.decode(token)
    assert parsed["sub"] == "genkeytest"
    warning_sources = [record.name for record in caplog.records if "ML-DSA" in record.getMessage()]
    if ktype == "SECP256R1":
        assert warning_sources == ["multikeyjwt.keygen", "multikeyjwt.jwt.issuer", "multikeyjwt.jwt.verifier"]
        assert all(record.levelno == logging.WARNING for record in caplog.records if "ML-DSA" in record.getMessage())
    else:
        assert not warning_sources


@pytest.mark.parametrize("ktype", KTYPES)
def test_keygen_nopassword(nice_tmpdir: str, ktype: str) -> None:
    """Test we can generate workable keys"""
    keypath = Path(nice_tmpdir) / Path("nopwtest.key")
    # use smaller keys in tests for speed
    genkey, genpub = generate_keypair(keypath, None, ktype=ktype, ksize=1024)

    issuer = Issuer(privkeypath=genkey)
    verifier = Verifier(pubkeypath=genpub)

    token = issuer.issue({"sub": "genkeytest"})
    parsed = verifier.decode(token)
    assert parsed["sub"] == "genkeytest"
