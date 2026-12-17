"""Generate synthetic local lab Root CA, valid mail cert, and expired untrusted cert (S05)."""

from pathlib import Path
import shutil
import subprocess
import sys

CERT_DIR = Path(__file__).resolve().parents[1] / "certs"


def _run_openssl(args: list[str]) -> None:
    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError("openssl binary not found on PATH")
    subprocess.run([openssl, *args], check=True, capture_output=True, text=True)


def generate_lab_certificates(output_dir: Path = CERT_DIR) -> dict[str, str]:
    """Create lab Root CA, valid leaf cert, and expired self-signed cert in gitignored certs/."""
    output_dir.mkdir(parents=True, exist_ok=True)
    ca_key = output_dir / "lab-ca.key"
    ca_crt = output_dir / "lab-ca.pem"
    mail_key = output_dir / "mail-cipheriq.key"
    mail_csr = output_dir / "mail-cipheriq.csr"
    mail_crt = output_dir / "mail-cipheriq.pem"
    bad_key = output_dir / "untrusted-s05.key"
    bad_crt = output_dir / "untrusted-s05.pem"

    # 1. Local Lab Root CA
    _run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_crt),
            "-days",
            "30",
            "-subj",
            "/CN=CipherIQ Lab Test Root CA/O=CipherIQ Lab",
        ]
    )

    # 2. Valid mail.cipheriq.test cert signed by Lab Root CA
    _run_openssl(
        [
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(mail_key),
            "-out",
            str(mail_csr),
            "-subj",
            "/CN=mail.cipheriq.test/O=CipherIQ Lab",
        ]
    )
    _run_openssl(
        [
            "x509",
            "-req",
            "-in",
            str(mail_csr),
            "-CA",
            str(ca_crt),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(mail_crt),
            "-days",
            "30",
        ]
    )
    mail_csr.unlink(missing_ok=True)
    (output_dir / "lab-ca.srl").unlink(missing_ok=True)

    # 3. Untrusted self-signed cert for S05 lab simulation
    _run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(bad_key),
            "-out",
            str(bad_crt),
            "-days",
            "1",
            "-subj",
            "/CN=untrusted.cipheriq.test/O=Untrusted Lab",
        ]
    )

    return {
        "ca_cert": str(ca_crt),
        "mail_cert": str(mail_crt),
        "untrusted_cert": str(bad_crt),
    }


if __name__ == "__main__":
    try:
        generated = generate_lab_certificates()
        print("Generated lab certificates:", generated)
    except Exception as exc:
        print(f"Certificate generation error: {exc}", file=sys.stderr)
        sys.exit(1)
