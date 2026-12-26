"""Resolve a PR range or preview a merge into the current branch using local Git refs."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unicodedata


def git(*args, env=None, allowed=(0,)):
    result = subprocess.run(
        ['git', '--no-optional-locks', *args], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if result.returncode not in allowed:
        raise ValueError(os.fsdecode(result.stderr).strip() or f'git {args[0]} failed')
    return os.fsdecode(result.stdout).removesuffix('\n')


def resolve(name):
    if not name or name.startswith('-'):
        raise ValueError('Expected a branch name or explicit ref')
    if not name.startswith(('refs/', 'origin/')) and name != 'HEAD':
        remote = f'refs/remotes/origin/{name}'
        if git('show-ref', '--verify', '--hash', remote, allowed=(0, 1, 128)):
            name = remote
    return name, git('rev-parse', '--verify', '--end-of-options', name + '^{commit}')


def changed(base, tip, env=None):
    # Return both paths of a rename so a removed import and its new home are in scope.
    paths = git('diff', '--no-ext-diff', '--no-renames', '--name-only', '-z', base, tip, '--', env=env)
    return sorted(paths.rstrip('\0').split('\0')) if paths else []


def ignored_collisions(paths):
    # Git's --no-overwrite-ignore alone can still replace ignored files during a merge.
    # Include file/directory conflicts and equivalent spellings on macOS.
    def key(name):
        return unicodedata.normalize('NFC', name.rstrip('/')).casefold()

    def parents(name):
        return (part.as_posix() for part in Path(name).parents)

    ignored = git('ls-files', '--others', '--ignored', '--exclude-standard', '--directory', '-z')
    ignored_paths = {key(name) for name in ignored.split('\0') if name}
    directories = {parent for name in ignored_paths for parent in parents(name)}

    def collides(name):
        return name in directories or name in ignored_paths or not ignored_paths.isdisjoint(parents(name))

    return sorted(path for path in paths if collides(key(path)))


def preview(head, source, incoming):
    # merge-tree writes result blobs and trees. Keep them out of the user's object store.
    objects = git('rev-parse', '--path-format=absolute', '--git-path', 'objects')
    with tempfile.TemporaryDirectory() as scratch:
        env = dict(os.environ, GIT_OBJECT_DIRECTORY=scratch)
        previous = env.get('GIT_ALTERNATE_OBJECT_DIRECTORIES')
        env['GIT_ALTERNATE_OBJECT_DIRECTORIES'] = objects + (os.pathsep + previous if previous else '')
        raw = git('merge-tree', '--write-tree', '--name-only', '-z', head, source, env=env, allowed=(0, 1))
        tree = raw.split('\0', 1)[0].strip()
        result_paths = changed(head, tree, env=env)
    # With -z a blank field separates conflicted paths from explanatory messages.
    conflicts = raw.split('\0\0', 1)[0].strip('\0').split('\0')[1:]
    collisions = ignored_collisions(set(incoming + result_paths + conflicts))
    return conflicts, collisions


def context(mode, ref):
    if git('rev-parse', '--show-prefix'):
        raise ValueError('Run from the root of the target repository.')
    source, tip = resolve(ref)
    head = git('rev-parse', '--verify', 'HEAD^{commit}')
    bases = git('merge-base', '--all', head, tip, allowed=(0, 1)).splitlines()
    if len(bases) != 1:
        raise ValueError('Expected one common ancestor, found ' + str(len(bases)))
    base = bases[0]
    branch = git('symbolic-ref', '--quiet', '--short', 'HEAD', allowed=(0, 1))
    status = git('status', '--porcelain=v1', '-z', '--no-renames', '--untracked-files=all')
    files = changed(base, head)
    report = dict(mode=mode, branch=branch or None, head=head, ref=source, tip=tip, merge_base=base,
                  branch_files=files, pending=status.rstrip('\0').split('\0') if status else [])
    if mode == 'review':
        report['range'] = f'{tip}...{head}'
    else:
        incoming = changed(base, tip)
        conflicts, collisions = ([], []) if base == tip else preview(head, tip, incoming)
        report.update(incoming_files=incoming, shared_files=sorted(set(files).intersection(incoming)),
                      already_integrated=base == tip, conflicts=conflicts, ignored_collisions=collisions)
    return report


def apply(report, expected):
    if not report['branch'] or expected != [report['branch'], report['head'], report['tip']]:
        raise ValueError('Branch or commits differ from the preview. Run the report again.')
    if report['pending']:
        raise ValueError('Local changes present. Keep them separate from the merge.')
    if report['ignored_collisions']:
        raise ValueError('Merge could overwrite ignored files. Inspect ignored_collisions before continuing.')
    for marker in ('MERGE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD', 'rebase-merge', 'rebase-apply', 'sequencer'):
        if Path(git('rev-parse', '--git-path', marker)).exists():
            raise ValueError(f'Another Git operation is in progress ({marker})')
    if report['already_integrated']:
        return 0
    # Even a fast-forward must leave HEAD unchanged for verification before committing.
    return subprocess.run([
        'git', 'merge', '--no-ff', '--no-commit', '--no-autostash', '--no-overwrite-ignore', report['tip'],
    ]).returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='mode', required=True)
    review = commands.add_parser('review')
    merge = commands.add_parser('merge')
    for cmd in (review, merge):
        cmd.add_argument('ref', nargs='?', default='develop')
    action = merge.add_mutually_exclusive_group()
    action.add_argument('--report', action='store_true', help='Preview only (default)')
    action.add_argument('--apply', nargs=3, metavar=('BRANCH', 'HEAD_SHA', 'SOURCE_SHA'),
                        help='Start a local merge matching the preview, leaving it uncommitted')
    args = parser.parse_args()
    try:
        report = context(args.mode, args.ref)
        print(json.dumps(report, indent=2), flush=True)
        if args.mode == 'merge' and args.apply:
            return apply(report, args.apply)
    except ValueError as exc:
        sys.exit(str(exc))
    return 0


if __name__ == '__main__':
    sys.exit(main())
