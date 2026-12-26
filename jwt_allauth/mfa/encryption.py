"""Versioned storage for the built-in allauth MFA adapter."""

from base64 import urlsafe_b64encode

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings
from django.utils.encoding import force_bytes
from django.views.decorators.debug import sensitive_variables

PREFIX = 'ja1:'


@sensitive_variables()
def _cipher(key):
    # Separate MFA storage from JWT signing, Django signing and other uses of SECRET_KEY.
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                   info=b'django-jwt-allauth/mfa/v1').derive(force_bytes(key))
    return Fernet(urlsafe_b64encode(derived))


@sensitive_variables()
def encrypt(value):
    return PREFIX + _cipher(settings.SECRET_KEY).encrypt(value.encode()).decode('ascii')


@sensitive_variables()
def decrypt(value):
    if not value.startswith(PREFIX):
        # TOTP secrets, recovery seeds and migrated codes from the original adapter.
        return value
    readers = [_cipher(settings.SECRET_KEY)]
    readers.extend(map(_cipher, settings.SECRET_KEY_FALLBACKS))
    return MultiFernet(readers).decrypt(value[len(PREFIX):].encode()).decode()


@sensitive_variables()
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
