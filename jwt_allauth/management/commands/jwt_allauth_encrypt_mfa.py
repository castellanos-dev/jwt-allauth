"""Backfill existing allauth MFA secrets without printing their contents."""

from django.apps import apps
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction


class Command(BaseCommand):
    help = 'Count legacy MFA records or re-encrypt them with the current key using --apply.'

    def add_arguments(self, parser):
        parser.add_argument('--apply', action='store_true', help='Write changes. Defaults to a dry run.')

    def handle(self, *args, **options):
        if not apps.is_installed('allauth.mfa'):
            raise CommandError('Install and enable allauth.mfa first.')
        if settings.MFA_ADAPTER != 'jwt_allauth.mfa.adapter.JWTAllAuthMFAAdapter':
            raise CommandError('Custom MFA adapters manage their own storage format.')
        if not getattr(settings, 'JWT_ALLAUTH_MFA_ENCRYPT_NEW_SECRETS', True):
            raise CommandError('Finish the rolling upgrade and enable encrypted writes first.')

        from allauth.mfa.models import Authenticator
        from cryptography.fernet import InvalidToken

        records = Authenticator.objects.filter(
            type__in=[Authenticator.Type.TOTP, Authenticator.Type.RECOVERY_CODES],
        )
        count = 0
        # Page by primary key so reads and writes never share an open SQLite cursor.
        last = None
        while True:
            page = records if last is None else records.filter(pk__gt=last)
            ids = list(page.order_by('pk').values_list('pk', flat=True)[:500])
            if not ids:
                break
            for pk in ids:
                try:
                    count += self._process(records, pk, options['apply'])
                except InvalidToken:
                    raise CommandError('Unreadable MFA data. Check SECRET_KEY_FALLBACKS before retrying.') from None
            last = ids[-1]
        action = 'updated' if options['apply'] else 'would be updated'
        self.stdout.write(f'{count} MFA record(s) {action}.')

    @staticmethod
    @transaction.atomic
    def _process(records, pk, apply):
        from jwt_allauth.mfa.encryption import rewrap

        # Read under lock to retain the current recovery-code consumption mask.
        row = (records.select_for_update() if apply else records).filter(pk=pk).first()
        if row is None:
            return 0
        data = row.data.copy()
        for field in ('secret', 'seed'):
            if field in data:
                data[field] = rewrap(data[field])
        if data.get('migrated_codes') is not None:
            data['migrated_codes'] = [rewrap(value) for value in data['migrated_codes']]
        if data == row.data:
            return 0
        if apply:
            row.data = data
            row.save(update_fields=['data'])
        return 1
