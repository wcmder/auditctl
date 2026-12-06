import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('snapshot', Path(__file__).parents[1] / 'helpers/snapshot.py')
snapshot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(snapshot)


class SnapshotTests(unittest.TestCase):
    def test_exclude_directory_names_at_every_depth_without_excluding_same_named_files(self):
        for directory in ('build', 'src/build', 'src/cache', 'src/building', 'BUILD', 'files'):
            (self.root / directory).mkdir(parents=True, exist_ok=True)
            (self.root / directory / 'source.txt').write_text('fixture')
        (self.root / 'files/build').write_text('same-named file')
        (self.root / '.gitignore').write_text('!src/build/source.txt\n')
        self.git('add', '.')
        result = snapshot.snapshot(self.root, exclude_dirs=['build', 'cache', 'build'])
        paths = {f['path'] for f in result['manifest']['files']}
        self.assertEqual(paths, {'.gitignore', 'src/building/source.txt', 'BUILD/source.txt', 'files/source.txt', 'files/build'})
        self.assertEqual(result['manifest']['exclude_dirs'], ['build', 'cache'])
        self.assertEqual(paths, {f['path'] for f in snapshot.snapshot(self.root, include_data=False, exclude_dirs=['cache', 'build'])['manifest']['files']})

    def test_exclude_directory_names_in_non_git_workspace(self):
        import shutil
        shutil.rmtree(self.root / '.git')
        (self.root / 'nested/cache').mkdir(parents=True)
        (self.root / 'nested/cache/secret.txt').write_text('excluded')
        (self.root / 'keep.txt').write_text('included')
        result = snapshot.snapshot(self.root, exclude_dirs=['cache'])
        self.assertEqual([f['path'] for f in result['manifest']['files']], ['keep.txt'])

    def test_exclude_directory_names_require_real_directory_matches(self):
        (self.root / 'file-only').write_text('not a directory')
        (self.root / 'ignored/empty').mkdir(parents=True)
        (self.root / '.gitignore').write_text('ignored/\n')
        (self.root / 'ignored/cache').mkdir()
        result = snapshot.snapshot(self.root, exclude_dirs=['ignored', 'empty', 'cache'])
        self.assertEqual(result['manifest']['exclude_dirs'], ['cache', 'empty', 'ignored'])
        (self.root / 'alias').symlink_to(self.root / 'ignored', target_is_directory=True)
        for name in ('missing', 'file-only', 'alias', 'EMPTY', self.root.name):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'not found in workspace'):
                snapshot.snapshot(self.root, exclude_dirs=[name])
        with self.assertRaisesRegex(ValueError, "'absent-a', 'absent-z'"):
            snapshot.snapshot(self.root, exclude_dirs=['ignored', 'absent-z', 'absent-a'])

    def test_exclude_directory_names_reject_paths_and_control_characters(self):
        for names in ([''], ['.'], ['..'], ['/tmp'], ['a/b'], ['a\\b'], ['a\n'], ['a\0'], 'cache', [42]):
            with self.assertRaisesRegex(ValueError, '--exclude-dir'):
                snapshot.snapshot(self.root, exclude_dirs=names)

    def test_large_source_file_uses_total_workspace_budget_without_per_file_cap(self):
        data = b'x' * (5 * 1024 * 1024)
        (self.root / 'large.txt').write_bytes(data)
        result = snapshot.snapshot(self.root)
        self.assertEqual(result['manifest']['files'][0]['bytes'], len(data))
        self.assertIsNone(result['manifest']['limits']['max_file_bytes'])
        with self.assertRaisesRegex(ValueError, 'total size budget'):
            snapshot.snapshot(self.root, max_workspace_mib=4)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        subprocess.run(['git', '-C', str(self.root), *args], check=True, stdout=subprocess.DEVNULL)

    def paths(self):
        result = snapshot.snapshot(self.root)
        return {item['path'] for item in result['manifest']['files']}, result

    def test_git_rules_tracked_ignored_dirty_and_untracked(self):
        (self.root / 'tracked.txt').write_text('original')
        (self.root / 'ignored.txt').write_text('secret')
        self.git('add', 'tracked.txt', 'ignored.txt')
        (self.root / '.gitignore').write_text('ignored.txt\n*.log\n!keep.log\n')
        (self.root / 'tracked.txt').write_text('modified')
        (self.root / 'untracked.txt').write_text('new')
        (self.root / 'skip.log').write_text('skip')
        (self.root / 'keep.log').write_text('keep')
        nested = self.root / 'nested'
        nested.mkdir()
        (nested / '.gitignore').write_text('excluded\n')
        (nested / 'excluded').write_text('skip')
        (nested / 'included').write_text('keep')
        names, result = self.paths()
        self.assertIn('tracked.txt', names)
        self.assertIn('untracked.txt', names)
        self.assertIn('keep.log', names)
        self.assertIn('nested/included', names)
        for name in ('ignored.txt', 'skip.log', 'nested/excluded'):
            self.assertNotIn(name, names)
        import base64
        self.assertEqual(base64.b64decode(next(f['data'] for f in result['files'] if f['path'] == 'tracked.txt')), b'modified')

    def test_builtin_credentials_and_custom_hosts_excluded(self):
        for directory in ('.auditctl', '.aws', '.codex', 'node_modules'):
            (self.root / directory).mkdir()
            (self.root / directory / 'secret').write_text('excluded')
        for name in ('.env', '.env.production', 'secret.pem', 'secret.key', 'custom-hosts.json', '.env.example'):
            (self.root / name).write_text('fixture')
        result = snapshot.snapshot(self.root, ['custom-hosts.json'])
        self.assertEqual([f['path'] for f in result['manifest']['files']], ['.env.example'])

    def test_links_and_special_files_fail_closed(self):
        (self.root / 'outside').symlink_to('/etc/passwd')
        with self.assertRaises(ValueError):
            self.paths()
        (self.root / 'outside').unlink()
        (self.root / 'regular').write_text('fixture')
        os.link(self.root / 'regular', self.root / 'hardlink')
        with self.assertRaises(ValueError):
            self.paths()

    def test_unicode_spaces_and_newlines_are_not_split(self):
        for name in ('two words.txt', 'new\nline.txt', 'résumé.txt'):
            (self.root / name).write_text('fixture')
        self.assertEqual(self.paths()[0], {'two words.txt', 'new\nline.txt', 'résumé.txt'})

    def test_non_git_workspace_uses_nested_gitignore_rules(self):
        import shutil
        shutil.rmtree(self.root / '.git')
        (self.root / '.gitignore').write_text('skip\n')
        (self.root / 'skip').write_text('excluded')
        (self.root / 'keep').write_text('included')
        nested = self.root / 'nested'
        nested.mkdir()
        (nested / '.gitignore').write_text('*.tmp\n!keep.tmp\n')
        (nested / 'skip.tmp').write_text('excluded')
        (nested / 'keep.tmp').write_text('included')
        self.assertEqual(self.paths()[0], {'.gitignore', 'keep', 'nested/.gitignore', 'nested/keep.tmp'})

    def test_all_nested_ignore_files_preserve_scope_precedence_and_negations(self):
        for name in ('one/deep', 'two', 'ignored/child'):
            (self.root / name).mkdir(parents=True)
        contents = {
            '.gitignore': '*.log\n/root-only.txt\nignored/\n!ignored/child/keep.txt\n',
            'one/.gitignore': '!keep.log\n/local-only.txt\n',
            'one/deep/.gitignore': 'keep.log\n!deep-keep.log\n',
            'two/.gitignore': '*.cache\n',
            'root-only.txt': 'excluded',
            'root.log': 'excluded',
            'one/keep.log': 'included',
            'one/local-only.txt': 'excluded',
            'one/deep/keep.log': 'excluded',
            'one/deep/deep-keep.log': 'included',
            'one/deep/local-only.txt': 'included',
            'two/keep.log': 'excluded',
            'two/local-only.txt': 'included',
            'two/skip.cache': 'excluded',
            'ignored/child/keep.txt': 'excluded'
        }
        for name, data in contents.items():
            (self.root / name).write_text(data)
        # Force-add ignored files to prove the upload filter also applies to tracked paths.
        self.git('add', '--force', '.')
        preview = snapshot.snapshot(self.root, include_data=False)
        upload = snapshot.snapshot(self.root, include_data=True)
        expected = {name for name, data in contents.items() if name.endswith('.gitignore') or data == 'included'}
        self.assertEqual({entry['path'] for entry in preview['manifest']['files']}, expected)
        self.assertEqual({entry['path'] for entry in upload['files']}, expected)

    def test_workspace_subdirectory_inherits_parent_rules_and_uses_its_own(self):
        nested = self.root / 'project'
        nested.mkdir()
        (self.root / '.gitignore').write_text('*.tmp\n')
        (nested / '.gitignore').write_text('*.cache\n!keep.cache\n')
        for name in ('skip.tmp', 'skip.cache', 'keep.cache', 'source.txt'):
            (nested / name).write_text('fixture')
        result = snapshot.snapshot(nested)
        self.assertEqual({item['path'] for item in result['manifest']['files']}, {'.gitignore', 'keep.cache', 'source.txt'})

    def test_submodule_rejected(self):
        self.git('update-index', '--add', '--cacheinfo', '160000,' + '1' * 40 + ',module')
        with self.assertRaisesRegex(ValueError, 'Submodules'):
            self.paths()
        (self.root / 'module').mkdir()
        (self.root / 'module/file.txt').write_text('excluded submodule')
        self.assertEqual(snapshot.snapshot(self.root, exclude_dirs=['module'])['manifest']['files'], [])

    def test_git_fsmonitor_hook_is_never_executed(self):
        hook = self.root / 'monitor.sh'
        hook.write_text('#!/bin/sh\ntouch ' + str(self.root / 'unexpected-execution') + '\n')
        hook.chmod(0o700)
        self.git('config', 'core.fsmonitor', str(hook))
        self.paths()
        self.assertFalse((self.root / 'unexpected-execution').exists())

    def test_git_clean_filter_is_never_executed(self):
        (self.root / 'tracked.txt').write_text('original')
        self.git('add', 'tracked.txt')
        (self.root / 'tracked.txt').write_text('changed')
        (self.root / '.gitattributes').write_text('*.txt filter=fixture\n')
        self.git('config', 'filter.fixture.clean', 'touch ' + str(self.root / 'unexpected-filter') + '; cat')
        self.git('config', 'filter.fixture.required', 'true')
        self.paths()
        self.assertFalse((self.root / 'unexpected-filter').exists())

    def test_default_accepts_more_than_32_mib_and_override_is_enforced(self):
        # Nine valid 4 MiB files exercise the former 32 MiB limit without giant files.
        for number in range(9):
            with (self.root / f'schema-{number}.json').open('wb') as stream:
                stream.truncate(4 * 1024 * 1024)
        result = snapshot.snapshot(self.root, include_data=False)
        self.assertEqual(result['manifest']['total_bytes'], 36 * 1024 * 1024)
        self.assertEqual(result['manifest']['limits']['max_workspace_mib'], 64)
        with self.assertRaisesRegex(ValueError, 'exceeds 32 MiB'):
            snapshot.snapshot(self.root, include_data=False, max_workspace_mib=32)
        for limit in (0, 129, True, '64'):
            with self.assertRaisesRegex(ValueError, 'integer between'):
                snapshot.snapshot(self.root, max_workspace_mib=limit)


if __name__ == '__main__':
    unittest.main()
