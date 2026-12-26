"""Run an installed consumer across a package upgrade using only disposable data."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def run(python, directory, *arguments, data=None):
    # The startproject command invokes django-admin from PATH.
    env = os.environ.copy()
    env.pop('DJANGO_SETTINGS_MODULE', None)
    env['PATH'] = str(python.parent) + os.pathsep + env['PATH']
    result = subprocess.run(
        [python, '-E', '-s', *arguments], cwd=directory, env=env,
        input=data, stdout=subprocess.PIPE,
    )
    if result.returncode and arguments[0] == 'manage.py':
        print(result.stdout.decode(errors='replace'), file=sys.stderr)
    result.check_returncode()
    return result.stdout


def verify_versions(root, args):
    imports = []
    for role in ('baseline', 'candidate'):
        info = run(getattr(args, role).absolute(), root, '-c', (
            'from importlib.metadata import version; import jwt_allauth; '
            'print(version("django-jwt-allauth"), jwt_allauth.__file__)'
        ))
        version, filename = os.fsdecode(info).strip().split(' ', 1)
        print(role, version, filename, flush=True)
        expected = getattr(args, role + '_version')
        if expected and expected != version:
            sys.exit(f'Expected {role} {expected}, found {version}')
        imports.append(Path(filename).resolve())
    if imports[0] == imports[1]:
        sys.exit('Both environments import the same package path. Install separate wheels.')


def check(baseline, candidate, root):
    run(baseline, root, '-m', 'jwt_allauth.bin.jwt_allauth', 'startproject', 'consumer')
    project = root / 'consumer'
    with (project / 'consumer/settings.py').open('a', encoding='utf-8') as settings:
        settings.write("\nALLOWED_HOSTS = ['testserver']\n")
    run(baseline, project, 'manage.py', 'makemigrations', 'jwt_allauth', '--noinput')
    run(baseline, project, 'manage.py', 'migrate', '--noinput')
    probe = str(Path(__file__).with_name('probe.py').absolute())
    # Keep the synthetic tokens in the pipe, out of argv, files and reports.
    sessions = run(baseline, project, probe, 'login')
    run(candidate, project, 'manage.py', 'makemigrations', 'jwt_allauth', '--check', '--dry-run', '--noinput')
    try:
        run(candidate, project, 'manage.py', 'migrate', '--check')
    except subprocess.CalledProcessError:
        plan = run(candidate, project, 'manage.py', 'migrate', '--plan')
        print(plan.decode(errors='replace'), file=sys.stderr)
        raise
    run(candidate, project, probe, 'continue', data=sessions)
    print('Passed with the baseline schema and settings (cookie and JSON).')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--baseline-version')
    parser.add_argument('--candidate-version')
    args = parser.parse_args()
    # Keep venv symlinks intact. Resolving both can select the same system Python.
    with tempfile.TemporaryDirectory() as work:
        verify_versions(Path(work), args)
        check(args.baseline.absolute(), args.candidate.absolute(), Path(work))
