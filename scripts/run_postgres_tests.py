"""Run session and security checks against a disposable local PostgreSQL service."""

import os
import sys
import tempfile
from pathlib import Path


def main():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import runtests
    from django.core.checks import run_checks
    from django.core.management import call_command
    from django.test.runner import DiscoverRunner

    runtests.settings.DATABASES = {'default': {
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': 'postgres', 'USER': 'postgres', 'HOST': '127.0.0.1',
        'PORT': os.environ['PGPORT'], 'PASSWORD': os.environ['POSTGRES_PASSWORD'],
        'TEST': {'NAME': 'test_jwt_allauth_' + str(os.getpid())},
    }}
    runtests.settings.DATABASES['accounts'] = {
        **runtests.settings.DATABASES['default'],
        'TEST': {'NAME': 'test_jwt_accounts_' + str(os.getpid())},
    }
    with tempfile.TemporaryDirectory() as directory:
        package = Path(directory) / 'consumer_migrations'
        package.mkdir()
        (package / '__init__.py').touch()
        sys.path.insert(0, directory)
        runtests.settings.MIGRATION_MODULES = {'jwt_allauth': package.name}
        runtests.django.setup()
        run_checks()  # Load the token models just as manage.py does before generating migrations.
        call_command('makemigrations', 'jwt_allauth', interactive=False)
        return bool(DiscoverRunner(interactive=False).run_tests([
            'tests.test_session_concurrency', 'tests.test_session_revocation',
            'tests.test_credential_revocation', 'tests.test_session_bookkeeping', 'tests.test_hardening',
        ]))


if __name__ == '__main__':
    sys.exit(main())
