from io import BytesIO
from zipfile import ZipFile, ZIP_DEFLATED

from flask import Flask, render_template, request, send_file
from werkzeug.utils import secure_filename

from crypto_utils import (
    DigiSignError,
    generate_key_pair,
    is_pdf_file,
    sign_pdf,
    verify_pdf
)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/signer", methods=["GET", "POST"])
def signer():
    error = None

    if request.method == "POST":
        action = request.form.get("action")

        try:
            if action == "generate":
                passphrase = request.form.get("passphrase", "")

                if len(passphrase) < 8:
                    raise DigiSignError("Passphrase minimal 8 karakter.")

                private_key, public_key, fingerprint = generate_key_pair(passphrase)

                output = BytesIO()

                with ZipFile(output, "w", ZIP_DEFLATED) as archive:
                    archive.writestr("private_key.pem", private_key)
                    archive.writestr("public_key.pem", public_key)
                    archive.writestr("FINGERPRINT.txt", fingerprint)

                output.seek(0)

                return send_file(
                    output,
                    mimetype="application/zip",
                    as_attachment=True,
                    download_name="digisign_keys.zip"
                )

            elif action == "sign":
                pdf_file = request.files.get("pdf_file")
                key_file = request.files.get("private_key")
                passphrase = request.form.get("sign_passphrase", "")

                if not pdf_file or not key_file:
                    raise DigiSignError("Pilih PDF dan private_key.pem.")

                pdf_bytes = pdf_file.read()
                private_key = key_file.read()

                if not is_pdf_file(pdf_bytes):
                    raise DigiSignError("File yang dipilih bukan PDF.")

                signature, _ = sign_pdf(
                    pdf_bytes,
                    private_key,
                    passphrase
                )

                filename = secure_filename(pdf_file.filename or "dokumen.pdf")
                filename = filename.rsplit(".", 1)[0] + ".sig"

                return send_file(
                    BytesIO(signature),
                    mimetype="application/json",
                    as_attachment=True,
                    download_name=filename
                )

            else:
                raise DigiSignError("Aksi tidak dikenal.")

        except DigiSignError as exc:
            error = str(exc)

        except Exception:
            error = "Terjadi kesalahan. Periksa kembali file dan data."

    return render_template("signer.html", error=error)


@app.route("/verifier", methods=["GET", "POST"])
def verifier():
    result = None
    error = None

    if request.method == "POST":
        try:
            pdf_file = request.files.get("pdf_file")
            sig_file = request.files.get("sig_file")
            public_file = request.files.get("public_key")

            if not pdf_file or not sig_file or not public_file:
                raise DigiSignError(
                    "Pilih file PDF, .sig, dan public_key.pem."
                )

            pdf_bytes = pdf_file.read()
            signature_bytes = sig_file.read()
            public_key = public_file.read()

            if not is_pdf_file(pdf_bytes):
                raise DigiSignError("Dokumen yang dipilih bukan PDF.")

            result = verify_pdf(
                pdf_bytes,
                signature_bytes,
                public_key
            )

        except DigiSignError as exc:
            error = str(exc)

        except Exception:
            error = "Terjadi kesalahan saat verifikasi."

    return render_template(
        "verifier.html",
        result=result,
        error=error
    )


@app.errorhandler(413)
def file_too_large(error):
    return "Ukuran file maksimal 16 MB.", 413


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )