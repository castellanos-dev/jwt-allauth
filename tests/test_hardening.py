from io import StringIO
from unittest.mock import patch

from allauth.mfa.adapter import get_adapter
from allauth.mfa.recovery_codes.internal.auth import RecoveryCodes
from allauth.mfa.totp.internal.auth import TOTP
from django.conf import settings
from django.core import signing
from django.core.management import call_command
from django.test import Client, override_settings
from django.urls import reverse

from jwt_allauth.constants import MFA_SALT, REFRESH_TOKEN_COOKIE
from jwt_allauth.mfa.storage import load_setup_secret, store_setup_secret
from jwt_allauth.tokens.models import GenericTokenModel, RefreshTokenWhitelistModel

from .mixins import TestsMixin


class MFAStorageTests(TestsMixin):
    def setUp(self):
        self.init()
        self.secret = 'A' * 32

    def test_setup_secret_confidentiality_and_legacy_reads(self):
        store_setup_secret(self.USER.pk, self.secret)
        row = GenericTokenModel.objects.get(user=self.USER)
        self.assertLessEqual(len(row.token), 255)
        with self.assertRaises(signing.BadSignature):
            signing.loads(row.token, salt=MFA_SALT)
        self.assertEqual(load_setup_secret(self.USER.pk), self.secret)
        for previous in (self.secret, signing.dumps(self.secret, salt=MFA_SALT)):
            row.token = previous
            row.save()
            self.assertEqual(load_setup_secret(self.USER.pk), self.secret)

    def test_active_factors_and_rotation(self):
        totp = TOTP.activate(self.USER, self.secret)
        recovery = RecoveryCodes.activate(self.USER)
        codes = recovery.get_unused_codes()
        adapter = get_adapter()
        encrypted = totp.instance.data['secret']
        self.assertNotEqual(encrypted, self.secret)
        self.assertEqual(adapter.decrypt(encrypted), self.secret)
        old_key = settings.SECRET_KEY
        with override_settings(SECRET_KEY='replacement-test-key', SECRET_KEY_FALLBACKS=[old_key]):
            self.assertEqual(adapter.decrypt(encrypted), self.secret)
            call_command('jwt_allauth_encrypt_mfa', '--apply', stdout=StringIO())
        with override_settings(SECRET_KEY='replacement-test-key', SECRET_KEY_FALLBACKS=[]):
            totp.instance.refresh_from_db()
            recovery.instance.refresh_from_db()
            self.assertEqual(adapter.decrypt(totp.instance.data['secret']), self.secret)
            self.assertEqual(recovery.get_unused_codes(), codes)

    def test_rolling_upgrade_and_backfill(self):
        with override_settings(JWT_ALLAUTH_MFA_ENCRYPT_NEW_SECRETS=False):
            totp = TOTP.activate(self.USER, self.secret)
            recovery = RecoveryCodes.activate(self.USER)
            self.assertTrue(recovery.validate_code(recovery.get_unused_codes()[0]))
            codes = recovery.get_unused_codes()
        self.assertEqual(get_adapter().decrypt(totp.instance.data['secret']), self.secret)
        call_command('jwt_allauth_encrypt_mfa', stdout=StringIO())
        totp.instance.refresh_from_db()
        self.assertEqual(totp.instance.data['secret'], self.secret)
        call_command('jwt_allauth_encrypt_mfa', '--apply', stdout=StringIO())
        totp.instance.refresh_from_db()
        recovery.instance.refresh_from_db()
        encrypted = totp.instance.data['secret']
        self.assertNotEqual(encrypted, self.secret)
        self.assertEqual(recovery.get_unused_codes(), codes)
        call_command('jwt_allauth_encrypt_mfa', '--apply', stdout=StringIO())
        totp.instance.refresh_from_db()
        self.assertEqual(totp.instance.data['secret'], encrypted)

    def test_unreadable_ciphertext_is_never_replaced(self):
        from django.core.management.base import CommandError
        row = TOTP.activate(self.USER, self.secret).instance
        row.data['secret'] = 'ja1:invalid'
        row.save()
        with self.assertRaises(CommandError):
            call_command('jwt_allauth_encrypt_mfa', '--apply', stdout=StringIO())
        row.refresh_from_db()
        self.assertEqual(row.data['secret'], 'ja1:invalid')

    def test_adapter_failure_preserves_pending_setup(self):
        store_setup_secret(self.USER.pk, self.secret)
        with patch.object(type(get_adapter()), 'encrypt', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                store_setup_secret(self.USER.pk, 'B' * 32)
        self.assertEqual(load_setup_secret(self.USER.pk), self.secret)


class RefreshProtectionTests(TestsMixin):
    def setUp(self):
        self.init()
        self.browser = Client(enforce_csrf_checks=True)

    def login(self):
        return self.browser.post(reverse('rest_login'), self.LOGIN_PAYLOAD, content_type='application/json')

    def test_default_does_not_require_csrf(self):
        self.assertEqual(self.login().status_code, 200)
        self.assertEqual(self.browser.post(self.refresh_url).status_code, 200)

    @override_settings(JWT_ALLAUTH_REFRESH_TOKEN_CSRF=True, JWT_ALLAUTH_CAPABILITY_COOKIE_CSRF=False)
    def test_cookie_requires_csrf_before_rotation(self):
        response = self.login()
        self.assertIn('csrftoken', response.cookies)
        before = set(RefreshTokenWhitelistModel.objects.values_list('jti', flat=True))
        self.assertEqual(self.browser.post(self.refresh_url).status_code, 403)
        self.assertEqual(set(RefreshTokenWhitelistModel.objects.values_list('jti', flat=True)), before)
        token = self.browser.cookies['csrftoken'].value
        rotated = self.browser.post(self.refresh_url, HTTP_X_CSRFTOKEN=token)
        self.assertEqual(rotated.status_code, 200)
        self.assertIn(REFRESH_TOKEN_COOKIE, rotated.cookies)

    @override_settings(JWT_ALLAUTH_REFRESH_TOKEN_CSRF=True, JWT_ALLAUTH_REFRESH_TOKEN_AS_COOKIE=False)
    def test_explicit_json_unchanged(self):
        response = self.login()
        data = {'refresh': response.json()['refresh']}
        self.assertEqual(self.browser.post(self.refresh_url, data, content_type='application/json').status_code, 200)

    @override_settings(JWT_ALLAUTH_THROTTLE_RATES={'login': '1/min'})
    def test_opt_in_limit_is_specific_to_login(self):
        self.assertEqual(self.login().status_code, 200)
        self.assertEqual(self.login().status_code, 429)
        self.assertEqual(self.browser.post(self.refresh_url).status_code, 200)


class ConfigurationTests(TestsMixin):
    def test_deploy_warnings(self):
        from django.apps import apps
        from jwt_allauth.checks import check_auth_deployment

        rest = {'DEFAULT_AUTHENTICATION_CLASSES': ['rest_framework_simplejwt.authentication.JWTAuthentication']}
        with override_settings(REST_FRAMEWORK=rest, JWT_ALLAUTH_ACCESS_TOKEN_SESSION_CHECK=True,
                               JWT_ALLAUTH_MFA_ENCRYPT_NEW_SECRETS=False), patch.object(
                apps.get_app_config('jwt_allauth'), 'verification_conflict', True):
            ids = {w.id for w in check_auth_deployment(None)}
            self.assertTrue({'jwt_allauth.W00' + str(i) for i in (6, 8, 9)} <= ids)
            self.assertIn('jwt_allauth.W010', ids)
            self.assertIn('jwt_allauth.W011', ids)

    def test_invalid_rate_fails_check(self):
        from jwt_allauth.checks import check_endpoint_rates

        for value in (None, [], {'login': '0/min'}, {'login': '2/week'}, {'typo': '2/min'}):
            with override_settings(JWT_ALLAUTH_THROTTLE_RATES=value):
                self.assertEqual(check_endpoint_rates(None)[0].id, 'jwt_allauth.E002')
