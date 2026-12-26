#!/usr/bin/env python3
"""
JWT Allauth CLI tool for creating and managing projects
"""
import sys
import os
import argparse
import subprocess
import re


def main():
    """
    Main entry point for the JWT Allauth CLI
    """
    parser = argparse.ArgumentParser(
        description='JWT Allauth command line tool',
        usage='jwt-allauth <command> [options]'
    )
    parser.add_argument('command', help='Command to run (e.g. startproject)')

    # Parse just the command argument first
    args, remaining_args = parser.parse_known_args()

    if args.command == 'startproject':
        # Handle startproject command
        project_parser = argparse.ArgumentParser(
            description='Create a new Django project with JWT Allauth pre-configured',
            usage='jwt-allauth startproject <name> [directory] [options]'
        )
        project_parser.add_argument('name', help='Name of the project')
        project_parser.add_argument('directory', nargs='?', help='Optional directory to create the project in')
        project_parser.add_argument('--email', default='False', help='Email configuration (True/False)')
        project_parser.add_argument('--template', help='Template directory to use as a base')

        project_args = project_parser.parse_args(remaining_args)

        # Get project arguments
        project_name = project_args.name
        target_dir = project_args.directory or project_name
        email_config = project_args.email.lower() == 'true'
        template = project_args.template

        try:
            # Build command for running django-admin startproject
            cmd = ["django-admin", "startproject", project_name]

            # Add directory if specified
            if project_args.directory:
                cmd.append(project_args.directory)

            # Add template if specified
            if template:
                cmd.extend(["--template", template])

            # Run django-admin startproject
            print(f"Creating Django project '{project_name}'...")
            result = subprocess.run(cmd, capture_output=True, text=True)

            if result.returncode != 0:
                print(f"❌ Error creating project: {result.stderr}")
                return 1

            print(f"✅ Created Django project '{project_name}'")

            # Step 2: Now modify the created project for JWT Allauth
            # Path to settings file
            settings_path = os.path.join(target_dir, project_name, 'settings.py')

            # Generate RSA keys for RS256 JWT signing
            keys_dir = os.path.join(target_dir, 'keys')
            rs256_ok = _generate_rsa_keys(keys_dir)
            if rs256_ok:
                print("✅ Generated RSA key pair for RS256 JWT signing (keys/)")
            else:
                print("⚠️  Could not generate RSA keys (cryptography not installed and openssl not found).")
                print("   The project will use HS256 symmetric signing as fallback.")
                print("   To switch to RS256 later, see: https://jwt-allauth.readthedocs.io/")

            # Modify settings.py to include JWT-allauth configuration
            _modify_settings(settings_path, email_config, project_name, rs256_ok)
            print("✅ Added JWT Allauth configuration to settings.py")

            # Add urls.py configuration
            urls_path = os.path.join(target_dir, project_name, 'urls.py')
            _modify_urls(urls_path)
            print("✅ Added JWT Allauth URLs to urls.py")

            _ensure_local_migration_modules(target_dir, project_name)
            print("✅ Configured local migration modules")

            # Create templates directory if needed
            if email_config:
                templates_dir = os.path.join(target_dir, 'templates')
                os.makedirs(templates_dir, exist_ok=True)
                print("✅ Created templates directory")

            # Final instructions
            print("\n✅ JWT Allauth project successfully created!")
            print("📋 Next steps:")
            print(f"   1. cd {target_dir}")
            print(f"   2. python manage.py makemigrations jwt_allauth")
            print(f"   3. python manage.py migrate")
            print(f"   4. python manage.py runserver")

            if email_config:
                print("\n⚠️ Email configuration is enabled. Please update your email settings in settings.py")

        except Exception as e:
            import traceback
            traceback.print_exc()
            print(f"❌ Unexpected error: {str(e)}")
            return 1

    elif args.command == 'help':
        parser.print_help()
        print("\nAvailable commands:")
        print("  startproject  - Create a new Django project with JWT Allauth pre-configured")

    else:
        print(f"❓ Unknown command: {args.command}")
        parser.print_help()
        return 1

    return 0


def _ensure_local_migration_modules(target_dir, project_name):
    migrations_dir = os.path.join(target_dir, project_name, 'migrations_external', 'jwt_allauth')
    os.makedirs(migrations_dir, exist_ok=True)

    init_files = [
        os.path.join(target_dir, project_name, 'migrations_external', '__init__.py'),
        os.path.join(target_dir, project_name, 'migrations_external', 'jwt_allauth', '__init__.py'),
    ]
    for init_file in init_files:
        if not os.path.exists(init_file):
            with open(init_file, 'w') as f:
                f.write('')

def _modify_settings(settings_path, email_config, project_module=None, rs256_ok=False):
    """Modify Django settings.py to include JWT Allauth configuration"""
    with open(settings_path, 'r') as f:
        settings_content = f.read()

    # If email configuration will be added, ensure that the settings file
    # has access to the `os` and `secrets` modules so that generated email
    # settings can read credentials from environment variables or generate
    # dummy defaults without hard-coding real secrets in clear text.
    imports = []
    if email_config and "import os" not in settings_content:
        imports.append("import os")
    if email_config and "import secrets" not in settings_content:
        imports.append("import secrets")
    if imports:
        settings_content = "\n".join(imports) + "\n" + settings_content

    # Detect whether MFA support is available in the current environment.
    # We only configure MFA-related apps and settings when the optional
    # django-allauth[mfa] dependency is actually installed, to avoid
    # breaking generated projects.
    mfa_installed = False
    try:
        import allauth.mfa  # type: ignore  # noqa
        import allauth.mfa.totp  # type: ignore  # noqa
        import allauth.mfa.recovery_codes  # type: ignore  # noqa
        # allauth ships the MFA modules even when its extra is absent.
        import qrcode.image.svg  # noqa: F401
        import jwt_allauth.mfa.encryption  # noqa: F401
    except Exception:  # pragma: no cover - purely defensive
        mfa_installed = False
    else:
        mfa_installed = True

    # Find INSTALLED_APPS content
    pattern = r"(INSTALLED_APPS\s*=\s*\[)(.*?)(,*\n*])"
    apps_lines = [
        "    'jwt_allauth',",
        "    'rest_framework',",
        "    'rest_framework.authtoken',",
        "    'allauth',",
        "    'allauth.account',",
        "    'allauth.socialaccount',",
    ]
    if mfa_installed:
        # Only add MFA-related apps when the optional allauth.mfa stack
        # is installed in the environment.
        apps_lines.append("    'allauth.mfa',")
    jwt_apps = "\n".join(apps_lines)

    # Replace keeping original Django apps and adding new ones before closing bracket
    settings_content = re.sub(pattern, fr'\1\2,\n{jwt_apps}\n]', settings_content, flags=re.DOTALL)

    # Add middleware
    pattern = r"(MIDDLEWARE\s*=\s*\[)(.*?)(,*\n*\])"
    allauth_middleware = "    'allauth.account.middleware.AccountMiddleware',"
    # Replace keeping original middleware and adding new one before closing bracket
    settings_content = re.sub(pattern, fr'\1\2,\n{allauth_middleware}\n]', settings_content, flags=re.DOTALL)

    # Add authentication backends
    auth_backends = """
# JWT Allauth user model
AUTH_USER_MODEL = 'jwt_allauth.JAUser'

# JWT Allauth adapter
ACCOUNT_ADAPTER = 'jwt_allauth.adapter.JWTAllAuthAdapter'

# Login configuration
ACCOUNT_LOGIN_METHODS = {'email'}
ACCOUNT_SIGNUP_FIELDS = ['email*', 'password1*', 'password2*']

# Authentication backends
AUTHENTICATION_BACKENDS = (
    # Needed to login by username in Django admin, regardless of `allauth`
    "django.contrib.auth.backends.ModelBackend",
    # `allauth` specific authentication methods, such as login by e-mail
    "allauth.account.auth_backends.AuthenticationBackend"
)

# Django Rest Framework settings
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': (
        'jwt_allauth.authentication.JWTAllAuthAuthentication',
    )
}

from datetime import timedelta

# JWT settings
JWT_ALLAUTH_ACCESS_TOKEN_LIFETIME = timedelta(minutes=30)
JWT_ALLAUTH_REFRESH_TOKEN_LIFETIME = timedelta(days=14)

# Sessions stay alive for as long as they are used and expire after
# JWT_ALLAUTH_REFRESH_TOKEN_LIFETIME of inactivity. Uncomment to also cap how long a
# session may live in total, no matter how often it is refreshed.
# JWT_ALLAUTH_SESSION_LIFETIME = timedelta(days=90)
"""
    # Add RS256 SIMPLE_JWT config if keys were generated successfully
    if rs256_ok:
        auth_backends += """
# JWT asymmetric signing (RS256)
# Keys are stored in keys/ directory (excluded from version control)
SIMPLE_JWT = {
    "ALGORITHM": "RS256",
    "SIGNING_KEY": (BASE_DIR / "keys" / "private.pem").read_text(),
    "VERIFYING_KEY": (BASE_DIR / "keys" / "public.pem").read_text(),
}
"""
    else:
        auth_backends += """
# JWT symmetric signing (HS256) — consider upgrading to RS256 for production.
# See https://jwt-allauth.readthedocs.io/ for details.
# JWT_ALLAUTH_SECRET_KEY = 'your-dedicated-jwt-secret-here'
"""
    settings_content += auth_backends

    # Only add MFA-related settings when the optional MFA dependencies
    # are installed. This keeps generated projects working even if
    # django-allauth[mfa] is not present.
    if mfa_installed:
        mfa_settings = """

# MFA configuration
JWT_ALLAUTH_MFA_TOTP_MODE = 'optional'
JWT_ALLAUTH_TOTP_ISSUER = None

# Cache configuration (required for MFA)
CACHES = {
    'default': {
        'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        'LOCATION': 'unique-snowflake',
    }
}
"""
        settings_content += mfa_settings

    # Social authentication. Written commented out on purpose: the endpoints answer 404
    # until a provider is configured, and a project that does not want social login
    # should not have to remove settings it never asked for.
    social_settings = """

# Social authentication
# The endpoints live under /jwt-allauth/social/ and need `pip install
# django-jwt-allauth[social]`. Fill in a provider to switch them on. Read the client id
# and secret from the environment; never commit them.
# SOCIALACCOUNT_PROVIDERS = {
#     'google': {
#         'APPS': [{
#             'client_id': os.environ.get('GOOGLE_CLIENT_ID', ''),
#             'secret': os.environ.get('GOOGLE_CLIENT_SECRET', ''),
#         }],
#     },
# }

# A provider that vouches for an address already held by an established local account
# signs that account in, keeping its password. Set to False to refuse instead, or to a
# list of provider ids to allow it only for the providers you trust.
# JWT_ALLAUTH_SOCIAL_EMAIL_LINKING = True

# Optional security controls. Prepare cookie clients to send X-CSRFToken before enabling.
# JWT_ALLAUTH_REFRESH_TOKEN_CSRF = True
# JWT_ALLAUTH_THROTTLE_RATES = {'login': '10/min', 'registration': '5/min'}
# JWT_ALLAUTH_ACCESS_TOKEN_SESSION_CHECK = True

# User invitations
# An admin creates the account and the invitee sets their own password. This adds the
# endpoints and leaves the public sign-up alone; use
# JWT_ALLAUTH_ADMIN_MANAGED_REGISTRATION instead to have invitations *replace* it.
# JWT_ALLAUTH_INVITATIONS = True
# PASSWORD_SET_REDIRECT = '/set-password/'  # your UI; omit to use the built-in form
"""
    settings_content += social_settings

    # Add email configuration if requested
    if email_config:
        email_settings = """
# Email configuration
EMAIL_VERIFICATION = True
EMAIL_BACKEND = 'django.core.mail.backends.smtp.EmailBackend'
EMAIL_HOST = os.environ.get('EMAIL_HOST', 'smtp.example.com')  # Configure or override via environment
EMAIL_PORT = int(os.environ.get('EMAIL_PORT', 587))
EMAIL_USE_TLS = os.environ.get('EMAIL_USE_TLS', 'True') == 'True'
EMAIL_HOST_USER = os.environ.get('EMAIL_HOST_USER') or f'dummy-user-{secrets.token_hex(4)}'
EMAIL_HOST_PASSWORD = os.environ.get('EMAIL_HOST_PASSWORD') or secrets.token_urlsafe(16)
DEFAULT_FROM_EMAIL = os.environ.get('DEFAULT_FROM_EMAIL', 'your-email@example.com')

# JWT Allauth settings
EMAIL_VERIFIED_REDIRECT = None  # URL to redirect after email verification
PASSWORD_RESET_REDIRECT = None  # URL for password reset form
"""
        settings_content += email_settings

    if project_module and "MIGRATION_MODULES" not in settings_content:
        migration_modules = f"""

MIGRATION_MODULES = {{
    'jwt_allauth': '{project_module}.migrations_external.jwt_allauth',
}}
"""
        settings_content += migration_modules

    with open(settings_path, 'w') as f:
        f.write(settings_content)

def _write_private_key(path, data):
    """
    Write a signing key readable only by its owner.

    The mode is set at creation rather than with a ``chmod`` afterwards: between the two
    there is a window in which the key sits world-readable, and this key signs every
    access token the project will ever issue. Authentication here is stateless by
    default, so a token minted with a stolen key is accepted without a single query.

    Args:
        path (str): Destination of the PEM.
        data (bytes): Encoded private key.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)


def _restrict(path, mode):
    """
    Narrow a path's permissions, tolerating a filesystem that does not carry them.

    Windows and most network mounts ignore the POSIX bits; the call is best effort there
    and the key is still written, because refusing to scaffold a project over it would
    help nobody.

    Args:
        path (str): File or directory to restrict.
        mode (int): Octal mode to apply.
    """
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _generate_rsa_keys(keys_dir):
    """Generate RSA 4096-bit key pair for RS256 JWT signing."""
    os.makedirs(keys_dir, exist_ok=True)
    # `makedirs` applies the umask, and does nothing at all when the directory already
    # exists, so the mode is set explicitly either way.
    _restrict(keys_dir, 0o700)
    private_path = os.path.join(keys_dir, 'private.pem')

    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
        )

        _write_private_key(private_path, private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))

        # The public half is meant to be read and copied around; it is left alone.
        with open(os.path.join(keys_dir, 'public.pem'), 'wb') as f:
            f.write(private_key.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            ))
    except ImportError:
        try:
            subprocess.run(
                ['openssl', 'genrsa', '-out', private_path, '4096'],
                capture_output=True, check=True,
            )
            subprocess.run(
                ['openssl', 'rsa', '-in', private_path,
                 '-pubout', '-out', os.path.join(keys_dir, 'public.pem')],
                capture_output=True, check=True,
            )
        except (FileNotFoundError, subprocess.CalledProcessError):
            return False
        # openssl creates the file itself, so this one is a narrowing after the fact.
        _restrict(private_path, 0o600)

    # Prevent keys from being committed to version control
    with open(os.path.join(keys_dir, '.gitignore'), 'w') as f:
        f.write('*.pem\n')

    return True


def _modify_urls(urls_path):
    """Modify Django urls.py to include JWT Allauth URLs"""
    with open(urls_path, 'r') as f:
        urls_content = f.read()

    no_comments_urls_content = re.sub(r'""".*?"""', '', urls_content, flags=re.DOTALL)

    # Add import for include if needed
    if "from django.urls import path" in no_comments_urls_content:
        if "include" not in no_comments_urls_content:
            urls_content = urls_content.replace(
                "from django.urls import path",
                "from django.urls import path, include"
            )
    elif "include" not in no_comments_urls_content:
        urls_content = "from django.urls import include\n" + urls_content

    # Add JWT-allauth URLs
    urls_pattern = r"(urlpatterns\s*=\s*\[)(.*?)(,*\n*\])"
    jwt_urls = "    path('jwt-allauth/', include('jwt_allauth.urls')),"
    urls_content = re.sub(urls_pattern, fr'\1\2,\n{jwt_urls}\n]', urls_content, flags=re.DOTALL)

    with open(urls_path, 'w') as f:
        f.write(urls_content)

if __name__ == '__main__':
    sys.exit(main())
