"""ECDSA P-256 / SHA-256 signing. The Android app verifies with SHA256withECDSA + X.509 public key."""
import base64
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def generate(key_dir):
    os.makedirs(key_dir, exist_ok=True)
    priv = ec.generate_private_key(ec.SECP256R1())
    pem = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    path = os.path.join(key_dir, "private.pem")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    pub = public_b64(priv)
    with open(os.path.join(key_dir, "public.b64"), "w") as f:
        f.write(pub)
    return path, pub


def load_private(path):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def public_b64(priv):
    der = priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode()


def sign(priv, data):
    return base64.b64encode(priv.sign(data, ec.ECDSA(hashes.SHA256()))).decode()


def verify(pub_b64, data, sig_b64):
    try:
        pub = serialization.load_der_public_key(base64.b64decode(pub_b64))
        pub.verify(base64.b64decode(sig_b64), data, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
