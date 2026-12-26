"""Integration tests for the two branch workflows. All Git writes stay in a temporary repo."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


TOOL = Path(__file__).with_name('branch_context.py').absolute()


class BranchContextTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
        self.env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull)
        self.git('init', '-q', '-b', 'develop')
        self.git('config', 'user.name', 'Test')
        self.git('config', 'user.email', 'test@example.com')
        self.base = self.commit('file.txt', 'original')
        self.git('switch', '-qc', 'feature')

    def command(self, *args):
        return subprocess.run(args, cwd=self.root, env=self.env, text=True, capture_output=True)

    def git(self, *args):
        result = self.command('git', *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def commit(self, path, text):
        (self.root / path).write_text(text)
        self.git('add', '-A')
        self.git('commit', '-qm', 'change')
        return self.git('rev-parse', 'HEAD')

    def tool(self, *args, error=False):
        result = self.command(sys.executable, TOOL, *args)
        if error:
            self.assertNotEqual(result.returncode, 0)
            return result.stderr
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def diverge(self, conflict=False):
        head = self.commit('file.txt', 'feature')
        self.git('switch', '-q', 'develop')
        source = self.commit('file.txt' if conflict else 'other.txt', 'incoming')
        self.git('switch', '-q', 'feature')
        return head, source

    def snapshot(self):
        return (self.git('rev-parse', 'HEAD'), self.git('show-ref'), self.git('ls-files', '-s'),
                self.git('status', '--porcelain'), self.git('count-objects', '-v'))

    def test_review_uses_common_ancestor_and_reports_pending_files_separately(self):
        head, source = self.diverge()
        (self.root / 'file.txt').rename(self.root / 'new name.txt')
        head = self.commit('new name.txt', 'feature')
        (self.root / 'draft').write_text('pending')
        (self.root / 'new name.txt').write_text('staged')
        self.git('add', 'new name.txt')
        (self.root / 'new name.txt').write_text('working')
        before = self.snapshot()
        review = self.tool('review')
        self.assertEqual(review['range'], f'{source}...{head}')
        self.assertEqual(review['branch_files'], ['file.txt', 'new name.txt'])
        self.assertEqual(review['pending'], ['MM new name.txt', '?? draft'])
        self.assertEqual(self.snapshot(), before)

    def test_uncommitted_only_is_visible(self):
        (self.root / 'note').write_text('pending')
        review = self.tool('review')
        self.assertEqual(review['branch_files'], [])
        self.assertEqual(review['pending'], ['?? note'])

    def test_remote_preferred_and_explicit_local_ref_respected(self):
        head, source = self.diverge()
        self.git('update-ref', 'refs/remotes/origin/develop', self.base)
        self.assertEqual(self.tool('review')['tip'], self.base)
        self.assertTrue(self.tool('merge')['already_integrated'])
        self.assertEqual(self.tool('merge', 'refs/heads/develop')['tip'], source)

    def test_unknown_ref_and_apply_in_review_are_rejected(self):
        before = self.snapshot()
        self.tool('merge', 'missing', error=True)
        self.tool('review', '--apply', 'feature', self.base, self.base, error=True)
        self.assertEqual(self.snapshot(), before)

    def test_conflict_preview_is_read_only(self):
        self.diverge(conflict=True)
        before = self.snapshot()
        report = self.tool('merge', '--report')
        self.assertEqual(report['shared_files'], ['file.txt'])
        self.assertEqual(report['conflicts'], ['file.txt'])
        self.assertEqual(self.snapshot(), before)
        self.assertFalse((self.root / '.git/MERGE_HEAD').exists())
        self.assertEqual((self.root / 'file.txt').read_text(), 'feature')

    def test_local_merge_leaves_both_commits_intact(self):
        head, source = self.diverge()
        report = self.tool('merge')
        self.assertEqual(report['branch_files'], ['file.txt'])
        self.assertEqual(report['incoming_files'], ['other.txt'])
        self.assertEqual(report['conflicts'], [])
        self.tool('merge', 'develop', '--apply', 'feature', head, source)
        self.assertEqual(self.git('rev-parse', 'HEAD'), head)
        self.assertEqual(self.git('rev-parse', 'MERGE_HEAD'), source)
        self.assertEqual(self.git('diff', '--cached', '--name-only'), 'other.txt')

    def test_fast_forward_still_waits_for_verification(self):
        self.git('switch', '-q', 'develop')
        source = self.commit('incoming', 'value')
        self.git('switch', '-q', 'feature')
        self.tool('merge', '--apply', 'feature', self.base, source)
        self.assertEqual(self.git('rev-parse', 'HEAD'), self.base)
        self.assertEqual(self.git('rev-parse', 'MERGE_HEAD'), source)

    def test_ignored_files_and_directories_are_preserved(self):
        self.git('switch', '-q', 'develop')
        (self.root / 'incoming').mkdir()
        (self.root / 'incoming/nested').write_text('tracked')
        (self.root / 'replaced').write_text('tracked')
        source = self.commit('private', 'tracked')
        self.git('switch', '-q', 'feature')
        (self.root / '.git/info/exclude').write_text('incoming\nreplaced/\nprivate\n')
        (self.root / 'replaced').mkdir()
        local = ['incoming', 'replaced/data', 'private']
        for path in local:
            (self.root / path).write_text('original')
        report = self.tool('merge')
        self.assertEqual(report['pending'], [])
        self.assertEqual(report['ignored_collisions'], ['incoming/nested', 'private', 'replaced'])
        self.assertIn('ignored', self.tool('merge', '--apply', 'feature', self.base, source, error=True))
        for path in local:
            self.assertEqual((self.root / path).read_text(), 'original')
        self.assertFalse((self.root / '.git/MERGE_HEAD').exists())

    def test_unrelated_ignored_directory_allows_local_merge(self):
        head, source = self.diverge()
        (self.root / '.git/info/exclude').write_text('.venv/\n')
        (self.root / '.venv').mkdir()
        (self.root / '.venv/state').write_text('keep')
        self.tool('merge', '--apply', 'feature', head, source)
        self.assertEqual((self.root / '.venv/state').read_text(), 'keep')
        self.assertEqual(self.git('rev-parse', 'MERGE_HEAD'), source)

    def test_stale_preview_dirty_tree_and_detached_head_block_apply(self):
        head, source = self.diverge()
        for branch, old, incoming in [('other', head, source), ('feature', self.base, source),
                                      ('feature', head, self.base)]:
            self.assertIn('differ', self.tool('merge', '--apply', branch, old, incoming, error=True))
        (self.root / 'note').write_text('keep this')
        self.assertIn('Local changes', self.tool('merge', '--apply', 'feature', head, source, error=True))
        self.assertEqual((self.root / 'note').read_text(), 'keep this')
        self.git('switch', '--detach', '-q')
        self.assertIn('differ', self.tool('merge', '--apply', 'feature', head, source, error=True))
        self.assertFalse((self.root / '.git/MERGE_HEAD').exists())
