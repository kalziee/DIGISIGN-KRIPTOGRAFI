import json
import pytest

from crypto_utils import (
    generate_key_pair,
    sign_pdf,
    verify_pdf
)


PDF_ASLI = b"%PDF-1.4\nContoh dokumen DigiSign\n%%EOF"
PASSPHRASE = "passphrase-kuat-123"


@pytest.fixture(scope="module")
def keys():
    return generate_key_pair(PASSPHRASE)


def test_pdf_asli_valid(keys):
    private_key, public_key, _ = keys

    signature, _ = sign_pdf(
        PDF_ASLI,
        private_key,
        PASSPHRASE
    )

    result = verify_pdf(
        PDF_ASLI,
        signature,
        public_key
    )

    assert result["status"] == "VALID"


def test_pdf_diubah_not_valid(keys):
    private_key, public_key, _ = keys

    signature, _ = sign_pdf(
        PDF_ASLI,
        private_key,
        PASSPHRASE
    )

    pdf_diubah = PDF_ASLI + b"X"

    result = verify_pdf(
        pdf_diubah,
        signature,
        public_key
    )

    assert result["status"] == "NOT VALID"


def test_public_key_salah_not_valid(keys):
    private_key, _, _ = keys

    _, public_key_lain, _ = generate_key_pair(
        "passphrase-lain-123"
    )

    signature, _ = sign_pdf(
        PDF_ASLI,
        private_key,
        PASSPHRASE
    )

    result = verify_pdf(
        PDF_ASLI,
        signature,
        public_key_lain
    )

    assert result["status"] == "NOT VALID"


def test_signature_rusak_not_valid(keys):
    private_key, public_key, _ = keys

    signature, _ = sign_pdf(
        PDF_ASLI,
        private_key,
        PASSPHRASE
    )

    metadata = json.loads(signature.decode("utf-8"))

    metadata["signature"] = "bukan-base64!!!"

    result = verify_pdf(
        PDF_ASLI,
        json.dumps(metadata).encode("utf-8"),
        public_key
    )

    assert result["status"] == "NOT VALID"


def test_metadata_diubah_signature_asli_tetap_valid(keys):
    private_key, public_key, _ = keys

    signature, _ = sign_pdf(
        PDF_ASLI,
        private_key,
        PASSPHRASE
    )

    metadata = json.loads(signature.decode("utf-8"))

    metadata["doc_sha256"] = "0" * 64
    metadata["key_fingerprint"] = "1" * 64

    result = verify_pdf(
        PDF_ASLI,
        json.dumps(metadata).encode("utf-8"),
        public_key
    )

    assert result["status"] == "VALID"