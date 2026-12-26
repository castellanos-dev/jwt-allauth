from io import StringIO
from unittest.mock import patch

from allauth.mfa.adapter import get_adapter
from allauth.mfa.recovery_codes.internal.auth import RecoveryCodes
from allauth.mfa.totp.internal.auth import TOTP
from django.conf import settings
from django.core import signing
from django.core.management import call_command
from django.test import Client, TransactionTestCase, override_settings
from django.urls import reverse

from jwt_allauth.constants import MFA_SALT, REFRESH_TOKEN_COOKIE
from jwt_allauth.mfa.adapter import JWTAllAuthMFAAdapter
from jwt_allauth.mfa.storage import load_setup_secret, store_setup_secret
from jwt_allauth.tokens.models import GenericTokenModel, RefreshTokenWhitelistModel

from .mixins import TestsMixin


class IssuerAdapter(JWTAllAuthMFAAdapter):
    def get_totp_issuer(self):
        return 'Test'


class ExternalStorageAdapter(JWTAllAuthMFAAdapter):
    def encrypt(self, text):
        raise NotImplementedError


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

    @override_settings(MFA_ADAPTER='tests.test_hardening.IssuerAdapter')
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

    @override_settings(MFA_ADAPTER='tests.test_hardening.ExternalStorageAdapter')
    def test_backfill_refuses_a_custom_format(self):
        from django.core.management.base import CommandError
        with self.assertRaises(CommandError):
            call_command('jwt_allauth_encrypt_mfa', '--apply', stdout=StringIO())

    def test_rolling_upgrade_and_backfill(self):
        with override_settings(JWT_ALLAUTH_MFA_ENCRYPT_NEW_SECRETS=False):
            totp = TOTP.activate(self.USER, self.secret)
            recovery = RecoveryCodes.activate(self.USER)
            self.assertTrue(recovery.validate_code(recovery.get_unused_codes()[0]))
            codes = recovery.get_unused_codes()
        self.assertEqual(get_adapter().decrypt(totp.instance.data['secret']), self.secret)
        with self.assertNumQueries(2):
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

    def test_migrated_recovery_codes_keep_their_values(self):
        recovery = RecoveryCodes.activate(self.USER)
        recovery.instance.data = {'migrated_codes': ['11111111', '22222222']}
        recovery.instance.save()
        call_command('jwt_allauth_encrypt_mfa', '--apply', stdout=StringIO())
        recovery.instance.refresh_from_db()
        stored = recovery.instance.data['migrated_codes']
        self.assertTrue(all(value.startswith('ja1:') for value in stored))
        self.assertEqual([get_adapter().decrypt(code) for code in stored], ['11111111', '22222222'])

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

    @override_settings(JWT_ALLAUTH_REFRESH_TOKEN_CSRF=False, JWT_ALLAUTH_THROTTLE_RATES={})
    def test_explicit_opt_out_uses_original_contract(self):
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

    @override_settings(JWT_ALLAUTH_REFRESH_TOKEN_CSRF=True, CSRF_HEADER_NAME='HTTP_X_XSRF_TOKEN')
    def test_custom_csrf_header(self):
        from jwt_allauth.schema import csrf_header_name
        self.assertEqual(csrf_header_name().lower(), 'x-xsrf-token')
        token = self.login().cookies['csrftoken'].value
        self.assertEqual(self.browser.post(self.refresh_url, HTTP_X_XSRF_TOKEN=token).status_code, 200)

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
            self.assertTrue({'jwt_allauth.W006', 'jwt_allauth.W008', 'jwt_allauth.W009'} <= ids)
            self.assertIn('jwt_allauth.W010', ids)
            self.assertIn('jwt_allauth.W011', ids)

    def test_invalid_rate_fails_check(self):
        from jwt_allauth.checks import check_endpoint_rates

        for value in (None, [], {'login': '0/min'}, {'login': '2/week'}, {'typo': '2/min'}):
            with override_settings(JWT_ALLAUTH_THROTTLE_RATES=value):
                self.assertEqual(check_endpoint_rates(None)[0].id, 'jwt_allauth.E002')


class MFATransactionTests(TestsMixin):
    def setUp(self):
        self.init()
        store_setup_secret(self.USER.pk, 'A' * 32)

    def test_setup_locks_user_before_replacing_an_existing_secret(self):
        from concurrent.futures import ThreadPoolExecutor

        from django.db import DatabaseError, connection, transaction
        from django.db.models.signals import pre_delete

        if connection.vendor != 'postgresql':
            self.skipTest('requires SELECT FOR UPDATE NOWAIT')

        def competing_writer():
            try:
                with transaction.atomic():
                    type(self.USER).objects.select_for_update(nowait=True).get(pk=self.USER.pk)
            except DatabaseError as exc:
                if getattr(exc.__cause__, 'sqlstate', None) == '55P03':
                    return 'locked'
                raise
            finally:
                connection.close()
            return 'unlocked'

        observed = []

        def before_delete(sender, instance, **kwargs):
            with ThreadPoolExecutor(max_workers=1) as pool:
                observed.append(pool.submit(competing_writer).result(timeout=10))

        pre_delete.connect(before_delete, sender=GenericTokenModel)
        try:
            store_setup_secret(self.USER.pk, 'B' * 32)
        finally:
            pre_delete.disconnect(before_delete, sender=GenericTokenModel)
        self.assertEqual(observed, ['locked'])

    def test_revoked_bootstrap_cannot_start_or_complete_setup(self):
        from jwt_allauth.mfa.storage import create_setup_challenge, delete_setup_challenge, get_setup_challenge_user

        def revoke_after_permission(challenge):
            user = get_setup_challenge_user(challenge)
            delete_setup_challenge(challenge)
            return user

        for route in ('jwt_allauth_mfa_setup', 'jwt_allauth_mfa_activate'):
            challenge = create_setup_challenge(self.USER.pk)
            with patch('jwt_allauth.mfa.permissions.get_setup_challenge_user', side_effect=revoke_after_permission):
                result = Client().post(reverse(route), {'setup_challenge_id': challenge, 'code': '123456'})
            self.assertEqual(result.status_code, 403)
            self.assertEqual(load_setup_secret(self.USER.pk), 'A' * 32)

    def test_failed_activation_rolls_back_factor_and_preserves_setup(self):
        from allauth.mfa.models import Authenticator
        from jwt_allauth.mfa.storage import create_setup_challenge

        challenge = create_setup_challenge(self.USER.pk)
        with patch.object(TOTP, 'validate_code', return_value=True), patch.object(
                RecoveryCodes, 'activate', side_effect=RuntimeError('test failure')):
            with self.assertRaises(RuntimeError):
                Client().post(reverse('jwt_allauth_mfa_activate'), {'setup_challenge_id': challenge, 'code': '123456'})
        self.assertFalse(Authenticator.objects.filter(user=self.USER).exists())
        self.assertEqual(load_setup_secret(self.USER.pk), 'A' * 32)

    def test_unreadable_setup_returns_controlled_error_without_mutation(self):
        from jwt_allauth.mfa.storage import create_setup_challenge
        row = GenericTokenModel.objects.get(user=self.USER)
        row.token = 'ja1:invalid'
        row.save()
        challenge = create_setup_challenge(self.USER.pk)
        response = Client().post(reverse('jwt_allauth_mfa_activate'),
                                 {'setup_challenge_id': challenge, 'code': '123456'})
        self.assertEqual(response.status_code, 503)
        self.assertNotIn(settings.SECRET_KEY.encode(), response.content)
        row.refresh_from_db()
        self.assertEqual(row.token, 'ja1:invalid')


class AccountsRouter:
    def db_for_read(self, model, **hints):
        return 'accounts'

    def db_for_write(self, model, **hints):
        return 'accounts'


class RoutedMFASetupTests(TransactionTestCase):
    databases = {'default', 'accounts'}

    @override_settings(DATABASE_ROUTERS=[AccountsRouter()])
    def test_enrolment_and_backfill_use_the_accounts_database(self):
        from allauth.mfa.models import Authenticator
        from django.contrib.auth import get_user_model
        from jwt_allauth.mfa.storage import create_setup_challenge

        user = get_user_model().objects.create_user(username='routed')
        data = {'setup_challenge_id': create_setup_challenge(user.pk)}
        with override_settings(JWT_ALLAUTH_MFA_ENCRYPT_NEW_SECRETS=False):
            self.assertEqual(self.client.post(reverse('jwt_allauth_mfa_setup'), data).status_code, 200)
            data['code'] = '123456'
            with patch.object(TOTP, 'validate_code', return_value=True):
                response = self.client.post(reverse('jwt_allauth_mfa_activate'), data)
            self.assertEqual(response.status_code, 200)
        call_command('jwt_allauth_encrypt_mfa', '--apply', stdout=StringIO())
        row = Authenticator.objects.using('accounts').get(type=Authenticator.Type.TOTP)
        self.assertTrue(row.data['secret'].startswith('ja1:'))
        self.assertFalse(Authenticator.objects.using('default').exists())
