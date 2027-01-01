"""AES-256-CBC + PKCS7 padding + Encrypt-then-HMAC-SHA256."""

import base64
import hashlib
import hmac
import json
import secrets

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class ProtocolError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def encode(data):
    return base64.b64encode(data).decode("ascii")


def decode(text):
    return base64.b64decode(text, validate=True)


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def keys(master, purpose):
    # Separate encryption/MAC keys and separate protocol message directions.
    material = HKDF(algorithm=hashes.SHA256(), length=64, salt=None,
                    info=("lect09/" + purpose).encode("ascii")).derive(master)
    return material[:32], material[32:]


def seal(master, purpose, payload, header):
    encryption_key, mac_key = keys(master, purpose)
    iv = secrets.token_bytes(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(canonical(payload)) + padder.finalize()
    encryptor = Cipher(algorithms.AES(encryption_key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    packet = {"header": dict(header), "iv": encode(iv), "ciphertext": encode(ciphertext)}
    packet["hmac"] = hmac.new(mac_key, canonical(packet), hashlib.sha256).hexdigest()
    return packet


def open_packet(master, purpose, packet):
    try:
        if not isinstance(packet, dict) or set(packet) != {"header", "iv", "ciphertext", "hmac"}:
            raise ValueError("Invalid envelope")
        encryption_key, mac_key = keys(master, purpose)
        signed = {name: packet[name] for name in ("header", "iv", "ciphertext")}
        expected = hmac.new(mac_key, canonical(signed), hashlib.sha256).hexdigest()
        # Authenticate header + IV + ciphertext BEFORE decrypting or unpadding.
        if not isinstance(packet["hmac"], str) or not hmac.compare_digest(expected, packet["hmac"]):
            raise ProtocolError("INTEGRITY", "HMAC không hợp lệ: gói tin đã bị thay đổi.")
        iv, ciphertext = decode(packet["iv"]), decode(packet["ciphertext"])
        decryptor = Cipher(algorithms.AES(encryption_key), modes.CBC(iv)).decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(padded) + unpadder.finalize()
        payload = json.loads(plaintext)
        if not isinstance(packet["header"], dict) or not isinstance(payload, dict):
            raise ValueError("Invalid message")
        return payload
    except ProtocolError:
        raise
    except (ValueError, TypeError, KeyError, UnicodeError) as error:
        raise ProtocolError("INTEGRITY", "Gói tin mã hóa không hợp lệ.") from error
