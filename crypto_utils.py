import base64
import hashlib
import json

from Crypto.PublicKey import RSA
from Crypto.Hash import SHA256
from Crypto.Signature import pss
from Crypto.Signature.pss import MGF1


class DigiSignError(Exception):
    pass


def is_pdf_file(data):
    """Memeriksa apakah file memiliki header PDF."""
    return bool(data) and b"%PDF-" in data[:1024]


def key_fingerprint(public_key):
    """Menghasilkan fingerprint SHA-256 dari public key."""
    public_der = public_key.public_key().export_key(format="DER")
    return hashlib.sha256(public_der).hexdigest()


def generate_key_pair(passphrase):
    """Membuat pasangan kunci RSA 3072-bit."""

    if not passphrase or len(passphrase) < 8:
        raise DigiSignError("Passphrase minimal 8 karakter.")

    key = RSA.generate(3072)

    private_key = key.export_key(
        format="PEM",
        passphrase=passphrase,
        pkcs=8,
        protection="scryptAndAES256-CBC"
    )

    public_key = key.public_key().export_key(format="PEM")

    fingerprint = key_fingerprint(key)

    return private_key, public_key, fingerprint


def sign_pdf(pdf_bytes, private_pem, passphrase):
    """Menandatangani dokumen PDF menggunakan RSA-PSS."""

    if not is_pdf_file(pdf_bytes):
        raise DigiSignError("Dokumen harus berupa PDF.")

    if not passphrase:
        raise DigiSignError("Passphrase harus diisi.")

    try:
        private_key = RSA.import_key(
            private_pem,
            passphrase=passphrase
        )
    except (ValueError, IndexError, TypeError):
        raise DigiSignError("Private key atau passphrase salah.")

    if not private_key.has_private():
        raise DigiSignError("File tersebut bukan private key.")

    # Menghitung hash dokumen menggunakan SHA-256
    digest = SHA256.new(pdf_bytes)

    # Membuat tanda tangan RSA-PSS
    signature = pss.new(
        private_key,
        mask_func=lambda seed, length: MGF1(
            seed, length, SHA256
        ),
        salt_bytes=32
    ).sign(digest)

    metadata = {
        "version": 1,
        "scheme": "RSASSA-PSS",
        "hash": "SHA-256",
        "mgf": "MGF1-SHA256",
        "salt_len": 32,
        "doc_sha256": digest.hexdigest(),
        "key_fingerprint": key_fingerprint(private_key),
        "signature": base64.b64encode(signature).decode("ascii")
    }

    signature_file = json.dumps(
        metadata,
        indent=4
    ).encode("utf-8")

    return signature_file, digest.hexdigest()


def verify_pdf(pdf_bytes, sig_bytes, public_pem):
    """Memverifikasi tanda tangan digital pada dokumen PDF."""

    if not is_pdf_file(pdf_bytes):
        raise DigiSignError("Dokumen bukan PDF.")

    if not sig_bytes:
        raise DigiSignError("File tanda tangan kosong.")

    if not public_pem:
        raise DigiSignError("Public key wajib diisi.")

    try:
        metadata = json.loads(sig_bytes.decode("utf-8"))

        required_fields = {
            "version",
            "scheme",
            "hash",
            "mgf",
            "salt_len",
            "doc_sha256",
            "key_fingerprint",
            "signature"
        }

        if not isinstance(metadata, dict):
            raise ValueError()

        if not required_fields.issubset(metadata):
            raise ValueError()

        if (
            metadata["version"] != 1
            or metadata["scheme"] != "RSASSA-PSS"
            or metadata["hash"] != "SHA-256"
            or metadata["mgf"] != "MGF1-SHA256"
            or metadata["salt_len"] != 32
        ):
            raise ValueError()

        signature = base64.b64decode(
            metadata["signature"],
            validate=True
        )

    except (UnicodeDecodeError, json.JSONDecodeError,
            ValueError, TypeError, KeyError):

        return {
            "valid": False,
            "status": "NOT VALID",
            "reason": "File tanda tangan rusak atau format tidak sesuai.",
            "calculated_hash": hashlib.sha256(pdf_bytes).hexdigest(),
            "stored_hash": "-"
        }

    try:
        public_key = RSA.import_key(public_pem)

        if public_key.has_private():
            public_key = public_key.public_key()

    except (ValueError, IndexError, TypeError):
        raise DigiSignError("Public key tidak valid.")

    calculated_hash = hashlib.sha256(pdf_bytes).hexdigest()

    fingerprint = key_fingerprint(public_key)

    # Hash dan fingerprint pada metadata hanya untuk diagnosis.
    hash_matches = metadata["doc_sha256"] == calculated_hash
    fingerprint_matches = metadata["key_fingerprint"] == fingerprint

    try:
        digest = SHA256.new(pdf_bytes)

        verifier = pss.new(
            public_key,
            mask_func=lambda seed, length: MGF1(
                seed, length, SHA256
            ),
            salt_bytes=32
        )

        verifier.verify(digest, signature)

    except (ValueError, TypeError):

        if not fingerprint_matches:
            reason = "Public key tidak sesuai dengan kunci penandatangan."

        elif not hash_matches:
            reason = "Dokumen PDF telah berubah setelah ditandatangani."

        else:
            reason = "Tanda tangan RSA-PSS tidak cocok."

        return {
            "valid": False,
            "status": "NOT VALID",
            "reason": reason,
            "calculated_hash": calculated_hash,
            "stored_hash": metadata["doc_sha256"]
        }

    return {
        "valid": True,
        "status": "VALID",
        "reason": "Tanda tangan RSA-PSS berhasil diverifikasi.",
        "calculated_hash": calculated_hash,
        "stored_hash": metadata["doc_sha256"]
    }