"""Generate sample files for the demo video into demo_data/.

All files are clearly marked as DEMO / SAMPLE. Run:
    python scripts/make_demo_data.py
"""
from __future__ import annotations

import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from PIL import Image, ImageDraw, ImageFont, features

OUT = Path(__file__).resolve().parent.parent / "demo_data"

FONT_CANDIDATES = {
    "latin": ["/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
              "/Library/Fonts/Arial Unicode.ttf",
              "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"],
    "si": ["/System/Library/Fonts/Supplemental/Sinhala Sangam MN.ttc",
           "/System/Library/Fonts/Sinhala Sangam MN.ttc",
           "/usr/share/fonts/truetype/noto/NotoSansSinhala-Regular.ttf"],
    "ta": ["/System/Library/Fonts/Supplemental/Tamil Sangam MN.ttc",
           "/System/Library/Fonts/Tamil Sangam MN.ttc",
           "/usr/share/fonts/truetype/noto/NotoSansTamil-Regular.ttf"],
}


def font(script: str, size: int):
    for path in FONT_CANDIDATES[script]:
        if Path(path).exists():
            # Complex-script shaping (Sinhala/Tamil) needs libraqm.
            layout = ImageFont.Layout.RAQM if features.check("raqm") else ImageFont.Layout.BASIC
            return ImageFont.truetype(path, size, layout_engine=layout)
    return ImageFont.load_default(size=size)


# --- 1. Vulnerable lab server -----------------------------------------------------


def make_lab_server() -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "LK"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "DEMO Lab Server (sample)"),
        x509.NameAttribute(NameOID.COMMON_NAME, "lab.demo.local"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365))
            .sign(key, hashes.SHA256()))
    # Only the certificate is written; the private key is thrown away.
    (OUT / "lab_server_rsa2048.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    (OUT / "nginx_vulnerable.conf").write_text("""\
# DEMO – vulnerable lab server config (sample, do not use)
server {
    listen 443 ssl;
    server_name lab.demo.local;

    ssl_certificate     /etc/nginx/certs/lab_server_rsa2048.crt;
    ssl_certificate_key /etc/nginx/certs/lab_server_rsa2048.key;

    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers ECDHE-RSA-AES128-SHA:DHE-RSA-AES128-SHA:DES-CBC3-SHA:RC4-SHA;
    ssl_prefer_server_ciphers on;
    ssl_dhparam /etc/nginx/dhparam-1024.pem;
}
""")

    (OUT / "sshd_config_sample").write_text("""\
# DEMO sshd_config (sample)
HostKey /etc/ssh/ssh_host_rsa_key
HostKey /etc/ssh/ssh_host_ecdsa_key
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1
HostKeyAlgorithms ssh-rsa,ecdsa-sha2-nistp256
MACs hmac-sha1,hmac-sha2-256
""")

    (OUT / "legacy_payments.py").write_text('''\
# DEMO legacy code (sample)
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, padding


def password_hash(pw: str) -> str:
    return hashlib.md5(pw.encode()).hexdigest()


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
''')


# --- 2. Sample circular (and a tampered copy) -------------------------------------


CIRCULAR_LINES = [
    ("DEMO – Ministry of Digital Economy (sample)", 44, "#b00020"),
    ("NOT A REAL GOVERNMENT DOCUMENT", 26, "#b00020"),
    ("", 20, "black"),
    ("Circular No: MDE/2026/045", 30, "black"),
    ("Date: 09 December 2026", 30, "black"),
    ("", 20, "black"),
    ("Subject: Fee for online birth certificate copies", 32, "black"),
    ("", 20, "black"),
    ("1. From 01 January 2027, a certified copy of a birth", 28, "black"),
    ("   certificate ordered online costs Rs. {fee} per copy.", 28, "black"),
    ("2. Payment is accepted only through the official", 28, "black"),
    ("   gov.lk portal. Officers must never ask for cash.", 28, "black"),
    ("3. Copies are delivered within 3 working days.", 28, "black"),
    ("", 20, "black"),
    ("Secretary (DEMO)", 28, "black"),
    ("Ministry of Digital Economy (sample)", 28, "black"),
]


def make_circular(fee: str) -> Image.Image:
    img = Image.new("RGB", (1240, 1000), "white")
    d = ImageDraw.Draw(img)
    d.rectangle([20, 20, 1219, 979], outline="#b00020", width=4)
    y = 60
    for text, size, colour in CIRCULAR_LINES:
        d.text((80, y), text.format(fee=fee), fill=colour, font=font("latin", size))
        y += size + 22
    return img


# --- 3. Fake WhatsApp-style notices ---------------------------------------------------

FAKE_NOTICES = {
    "si": [
        "සුබ පැතුම්! ඔබ රු. 50,000 ක රජයේ සහනාධාරයක් දිනා ඇත.",
        "මුදල් ලබා ගැනීමට පැය 24 ක් ඇතුළත",
        "රු. 1,500 ක ලියාපදිංචි ගාස්තුවක් ගෙවන්න.",
        "ඔබේ NIC අංකය සහ බැංකු විස්තර මෙහි ඇතුළත් කරන්න:",
        "http://gov-lk-sahana.top/claim",
        "විමසීම්: 0771234567",
        "දැන්ම ක්‍රියා කරන්න! මෙය අවසාන දැනුම්දීමයි.",
    ],
    "ta": [
        "வாழ்த்துக்கள்! நீங்கள் ரூ. 50,000 அரசு நிவாரணம் வென்றுள்ளீர்கள்.",
        "பணத்தைப் பெற 24 மணி நேரத்திற்குள்",
        "ரூ. 1,500 பதிவுக் கட்டணம் செலுத்துங்கள்.",
        "உங்கள் NIC எண் மற்றும் வங்கி விவரங்களை இங்கே உள்ளிடவும்:",
        "http://gov-lk-nivaranam.top/claim",
        "தொடர்புக்கு: 0771234567",
        "உடனே செயல்படுங்கள்! இது இறுதி அறிவிப்பு.",
    ],
}


def make_fake_notice(lang: str) -> Image.Image:
    img = Image.new("RGB", (900, 760), "#e5ddd5")  # chat background
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, 900, 70], fill="#075e54")
    d.text((24, 20), "Forwarded many times  ›  Govt Relief Lanka", fill="white", font=font("latin", 26))
    d.rounded_rectangle([30, 100, 870, 640], radius=18, fill="#dcf8c6")
    d.text((50, 115), "↪ Forwarded", fill="#777", font=font("latin", 22))
    y = 160
    for line in FAKE_NOTICES[lang]:
        is_url = line.startswith("http")
        f = font("latin", 26) if is_url or line.isascii() else font(lang, 28)
        d.text((50, y), line, fill="#1a73e8" if is_url else "black", font=f)
        y += 62
    d.rectangle([0, 670, 900, 760], fill="#b00020")
    d.text((450, 715), "SAMPLE FAKE NOTICE FOR DEMO", fill="white", font=font("latin", 34), anchor="mm")
    return img


def main() -> None:
    OUT.mkdir(exist_ok=True)
    make_lab_server()
    original = make_circular("250")
    original.save(OUT / "circular_MDE-2026-045.png")
    original.save(OUT / "circular_MDE-2026-045.pdf")
    make_circular("2500").save(OUT / "circular_MDE-2026-045_TAMPERED.png")
    for lang in FAKE_NOTICES:
        make_fake_notice(lang).save(OUT / f"fake_notice_{lang}.png")
    print("raqm (complex script shaping):", features.check("raqm"))
    for p in sorted(OUT.iterdir()):
        print(" ", p.name)


if __name__ == "__main__":
    main()
