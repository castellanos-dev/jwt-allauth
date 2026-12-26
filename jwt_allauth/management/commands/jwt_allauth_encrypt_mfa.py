"""Backfill existing allauth MFA secrets without printing their contents."""

from django.apps import apps
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import router, transaction
from django.utils.module_loading import import_string


class Command(BaseCommand):
    help = 'Count legacy MFA records or re-encrypt them with the current key using --apply.'

    def add_arguments(self, parser):
        parser.add_argument('--apply', action='store_true', help='Write changes. Defaults to a dry run.')

    def handle(self, *args, **options):
        if not apps.is_installed('allauth.mfa'):
            raise CommandError('Install and enable allauth.mfa first.')
        from jwt_allauth.mfa.adapter import JWTAllAuthMFAAdapter
        adapter = import_string(settings.MFA_ADAPTER)
        if (getattr(adapter, 'encrypt', None) is not JWTAllAuthMFAAdapter.encrypt
                or getattr(adapter, 'decrypt', None) is not JWTAllAuthMFAAdapter.decrypt):
            raise CommandError('Custom MFA adapters manage their own storage format.')
        if not getattr(settings, 'JWT_ALLAUTH_MFA_ENCRYPT_NEW_SECRETS', True):
            raise CommandError('Finish the rolling upgrade and enable encrypted writes first.')

        from allauth.mfa.models import Authenticator
        from cryptography.fernet import InvalidToken

        alias = router.db_for_write(Authenticator)
        records = Authenticator.objects.using(alias).filter(
            type__in=[Authenticator.Type.TOTP, Authenticator.Type.RECOVERY_CODES],
        )
        count = 0
        # Page by primary key so reads and writes never share an open SQLite cursor.
        last = None
        while True:
            page = records if last is None else records.filter(pk__gt=last)
            batch = list(page.order_by('pk').only('pk', 'data')[:500])
            if not batch:
                break
            for row in batch:
                try:
                    if options['apply']:
                        count += self._update(records, row.pk)
                    else:
                        count += self._rewrapped(row.data) != row.data
                except InvalidToken:
                    raise CommandError('Unreadable MFA data. Check SECRET_KEY_FALLBACKS before retrying.') from None
            last = batch[-1].pk
        action = 'updated' if options['apply'] else 'would be updated'
        self.stdout.write(f'{count} MFA record(s) {action}.')

    def _update(self, records, pk):
        # Re-read under lock to retain the current recovery-code consumption mask.
        with transaction.atomic(using=records.db):
            row = records.select_for_update().filter(pk=pk).first()
            if row is None:
                return 0
            data = self._rewrapped(row.data)
            if data == row.data:
                return 0
            row.data = data
            row.save(using=records.db, update_fields=['data'])
            return 1

    @staticmethod
    def _rewrapped(original):
        from jwt_allauth.mfa.encryption import rewrap

        data = original.copy()
        for field in ('secret', 'seed'):
            if field in data:
                data[field] = rewrap(data[field])
        if data.get('migrated_codes') is not None:
            data['migrated_codes'] = [rewrap(value) for value in data['migrated_codes']]
        return data
