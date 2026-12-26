"""Versioned storage for the built-in allauth MFA adapter."""

from base64 import urlsafe_b64encode

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings
from django.utils.encoding import force_bytes

PREFIX = 'ja1:'


def _cipher(key):
    # Separate MFA storage from JWT signing, Django signing and other uses of SECRET_KEY.
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                   info=b'django-jwt-allauth/mfa/v1').derive(force_bytes(key))
    return Fernet(urlsafe_b64encode(derived))


def encrypt(value):
    return PREFIX + _cipher(settings.SECRET_KEY).encrypt(value.encode()).decode('ascii')


def decrypt(value):
    if not value.startswith(PREFIX):
        # TOTP secrets, recovery seeds and migrated codes from the original adapter.
        return value
    keys = [settings.SECRET_KEY, *settings.SECRET_KEY_FALLBACKS]
    return MultiFernet([_cipher(k) for k in keys]).decrypt(value[len(PREFIX):].encode()).decode()


def rewrap(value):
    """Leave current ciphertext intact so an interrupted backfill can be repeated."""
    if value.startswith(PREFIX):
        try:
            _cipher(settings.SECRET_KEY).decrypt(value[len(PREFIX):].encode())
        except InvalidToken:
            pass  # Try the configured fallback keys. Unreadable records must not be overwritten.
        else:
            return value
    return encrypt(decrypt(value))
