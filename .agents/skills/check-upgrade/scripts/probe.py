"""Child process of session.py. Only the parent supplies the generated project."""

import json
import os
from pathlib import Path
import secrets
import sys

import django


def expect(response, status, step):
    if response.status_code != status:
        raise RuntimeError(f'{step} returned {response.status_code}, expected {status}')
    return response.json()


def credentials(response, mode, step):
    body = expect(response, 200, step)
    cookie = response.cookies.get('refresh_token')
    if mode == 'cookie':
        if not cookie or not cookie['httponly'] or 'refresh' in body:
            raise RuntimeError(f'{step} changed cookie delivery')
        return body['access'], cookie.value
    if cookie:
        raise RuntimeError(f'{step} set a cookie in JSON mode')
    return body['access'], body['refresh']


def login(client, mode):
    from allauth.account.models import EmailAddress
    from django.contrib.auth import get_user_model

    email = f'{mode}@example.com'
    password = secrets.token_urlsafe(24)
    user = get_user_model().objects.create_user(username=mode, email=email, password=password)
    EmailAddress.objects.create(user=user, email=email, verified=True, primary=True)
    payload = {'email': email, 'password': password}
    response = client.post('/jwt-allauth/login/', payload, content_type='application/json')
    return credentials(response, mode, 'login')


def resume(client, mode, access, refresh):
    def profile(token):
        response = client.get('/jwt-allauth/user/', HTTP_AUTHORIZATION=f'Bearer {token}')
        if expect(response, 200, 'profile')['email'] != f'{mode}@example.com':
            raise RuntimeError('Profile changed identity')

    def payload(token):
        if mode == 'cookie':
            client.cookies['refresh_token'] = token
            return {}
        return {'refresh': token}

    profile(access)
    response = client.post('/jwt-allauth/refresh/', payload(refresh), content_type='application/json')
    new_access, new_refresh = credentials(response, mode, 'refresh')
    if new_refresh == refresh:
        raise RuntimeError('Refresh did not rotate')
    profile(new_access)
    response = client.post('/jwt-allauth/logout/', payload(new_refresh), content_type='application/json',
                           HTTP_AUTHORIZATION=f'Bearer {new_access}')
    expect(response, 200, 'logout')


def main(phase):
    sys.path.insert(0, str(Path.cwd()))
    os.environ['DJANGO_SETTINGS_MODULE'] = 'consumer.settings'
    django.setup()
    from django.test import Client, override_settings
    from jwt_allauth.tokens.models import RefreshTokenWhitelistModel

    sessions = {} if phase == 'login' else json.load(sys.stdin)
    for mode in ('cookie', 'json'):
        options = {} if mode == 'cookie' else {'JWT_ALLAUTH_REFRESH_TOKEN_AS_COOKIE': False}
        with override_settings(**options):
            client = Client(enforce_csrf_checks=True)
            if phase == 'login':
                sessions[mode] = login(client, mode)
            else:
                resume(client, mode, *sessions[mode])
    if phase == 'login':
        json.dump(sessions, sys.stdout)
    elif RefreshTokenWhitelistModel.objects.exists():
        raise RuntimeError('Session rows remain after logout')


if __name__ == '__main__':
    main(sys.argv[1])
