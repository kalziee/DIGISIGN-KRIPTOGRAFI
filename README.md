# DigiSign – Digital Signature Application

DigiSign adalah aplikasi tanda tangan digital berbasis Python yang digunakan untuk menandatangani dan memverifikasi keaslian dokumen PDF menggunakan kriptografi kunci publik.

## Fitur Utama

- **Generate Key Pair:** Membuat pasangan private key dan public key menggunakan RSA 3072-bit.
- **Digital Signature:** Menandatangani dokumen PDF menggunakan skema RSA-PSS dan SHA-256.
- **Signature Verification:** Memverifikasi tanda tangan digital menggunakan public key.
- **Document Integrity:** Memeriksa apakah dokumen mengalami perubahan setelah ditandatangani.
- **Key Fingerprint:** Menghasilkan fingerprint SHA-256 dari public key.
- **Signature Metadata:** Menyimpan informasi tanda tangan dalam format JSON dengan ekstensi `.sig`.

## Teknologi yang Digunakan

- Python
- Flask
- PyCryptodome
- RSA 3072-bit
- SHA-256
- RSA-PSS
- MGF1-SHA256
- HTML dan CSS

## Struktur Proyek

```text
DIGISIGN-KRIPTOGRAFI/
│
├── app.py
├── crypto_utils.py
├── requirements.txt
├── .gitignore
│
├── static/
│   └── style.css
│
├── templates/
│   ├── index.html
│   ├── signer.html
│   └── verifier.html
│
└── tests/
    └── test_crypto.py
```

## Instalasi

1. Clone repository:

```bash
git clone https://github.com/kalziee/DIGISIGN-KRIPTOGRAFI.git
```

2. Masuk ke direktori proyek:

```bash
cd DIGISIGN-KRIPTOGRAFI
```

3. Buat virtual environment:

```bash
python -m venv .venv
```

4. Aktifkan virtual environment di Windows:

```powershell
.venv\Scripts\Activate.ps1
```

5. Instal seluruh dependensi:

```bash
pip install -r requirements.txt
```

## Menjalankan Aplikasi

Jalankan perintah:

```bash
python app.py
```

Kemudian buka browser dan akses:

```text
http://127.0.0.1:5000
```

## Alur Penggunaan

1. Buat pasangan private key dan public key menggunakan passphrase minimal 8 karakter.
2. Simpan file kunci yang diunduh dengan aman.
3. Pilih dokumen PDF dan private key untuk membuat tanda tangan digital.
4. Unduh file tanda tangan dengan ekstensi `.sig`.
5. Untuk verifikasi, masukkan dokumen PDF, file `.sig`, dan public key.
6. Sistem akan menampilkan hasil verifikasi berupa VALID atau NOT VALID.

## Batasan Aplikasi

- Dokumen yang diproses harus berformat PDF.
- Ukuran unggahan maksimal 16 MB.
- Private key dilindungi menggunakan passphrase.
- Private key harus dijaga kerahasiaannya dan tidak dibagikan kepada pihak lain.

## Pengembang

**Kelompok 3**

Proyek ini dikembangkan sebagai proyek pembelajaran di bidang Kriptografi dan Keamanan Informasi.
