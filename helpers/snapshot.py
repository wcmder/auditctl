"""Read-only workspace selection and bounded, no-follow snapshots."""
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import shutil
import re
import subprocess
import sys
import tempfile

DEFAULT_WORKSPACE_MIB = 64
MAX_WORKSPACE_MIB = 128
MAX_FILES = 10000
DENIED_DIRS = {'.git', '.auditctl', '.ssh', '.aws', '.codex', '.agents', 'node_modules', 'audit-results', '__pycache__'}
GIT_BINARY = shutil.which('git', path='/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin') or 'git'


class WorkspaceLimitExceeded(ValueError):
    pass


def git(root, args, **kwargs):
    env = {key: os.environ[key] for key in ('HOME', 'XDG_CONFIG_HOME') if key in os.environ}
    env['PATH'] = '/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin'
    base = [GIT_BINARY, '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null', '-C', str(root)]
    # Even `git status` can invoke repository-configured clean/process filters.
    config = subprocess.run([*base, 'config', '--null', '--name-only', '--get-regexp', r'^filter\..*\.(clean|smudge|process|required)$'],
                            env=env, capture_output=True)
    filters = set()
    for raw in config.stdout.split(b'\0'):
        key = raw.decode('utf8', errors='strict')
        if re.fullmatch(r'filter\..+\.(clean|smudge|process|required)', key, re.DOTALL):
            filters.add(key.rsplit('.', 1)[0])
    for name in filters:
        base.extend(['-c', name + '.clean=', '-c', name + '.smudge=', '-c', name + '.process=', '-c', name + '.required=false'])
    return subprocess.run([*base, *args],
                          env=env, capture_output=True, **kwargs)


def excluded(path, extra, exclude_dirs=()):
    parts = path.split('/')
    name = parts[-1]
    return (path in extra or any(p in exclude_dirs for p in parts[:-1]) or any(p in DENIED_DIRS for p in parts)
            or name.endswith(('.pem', '.key', '.p12', '.pfx'))
            or name in {'id_rsa', 'id_ed25519', 'id_ecdsa'}
            or (name.startswith('.env') and name not in {'.env.example', '.env.sample', '.env.template'}))


def safe_read(root_fd, path, remaining_bytes):
    parts = path.split('/')
    if not path or any(p in {'', '.', '..'} for p in parts) or path.startswith('/') or '\\' in path:
        raise ValueError('Unsafe workspace path')
    fd = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            before = os.fstat(leaf)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise ValueError('Only regular, non-hardlinked files can be uploaded')
            if before.st_size > remaining_bytes:
                raise WorkspaceLimitExceeded('Workspace exceeds its total size budget')
            with os.fdopen(os.dup(leaf), 'rb') as stream:
                data = stream.read(remaining_bytes + 1)
            after = os.fstat(leaf)
            if len(data) != before.st_size or (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise ValueError('File changed during snapshot; retry with a stable workspace')
            return data
        finally:
            os.close(leaf)
    finally:
        os.close(fd)


def validate_excluded_directories(root, names):
    """Match actual directory basenames, including empty and Git-ignored trees."""
    missing = set(names)
    if not missing:
        return
    def walk_error(error):
        raise ValueError('Cannot verify --exclude-dir directories: ' + str(error)) from error
    # fwalk does not follow symlinks, including during descent after a rename.
    for _, directories, _, directory_fd in os.fwalk(root, follow_symlinks=False, onerror=walk_error):
        for name in missing.intersection(directories):
            try:
                info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            except OSError as error:
                walk_error(error)
            if stat.S_ISDIR(info.st_mode):
                missing.remove(name)
        if not missing:
            return
    raise ValueError('--exclude-dir directory name(s) not found in workspace: '
                     + ', '.join(repr(name) for name in sorted(missing)))


def snapshot(root, extra=(), include_data=True, max_workspace_mib=DEFAULT_WORKSPACE_MIB, exclude_dirs=()):
    if not isinstance(exclude_dirs, (list, tuple)) or any(not isinstance(name, str) or not name or name in ('.', '..') or '/' in name or '\\' in name or any(ord(c) < 32 or ord(c) == 127 for c in name) for name in exclude_dirs):
        raise ValueError('--exclude-dir requires a directory name, not a path (no slash, backslash, dot, dot-dot or control characters)')
    exclude_dirs = set(exclude_dirs)
    if type(max_workspace_mib) is not int or not 1 <= max_workspace_mib <= MAX_WORKSPACE_MIB:
        raise ValueError('max-workspace-mib must be an integer between 1 and 128')
    max_total = max_workspace_mib * 1024 * 1024
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError('Workspace must be a directory')
    validate_excluded_directories(root, exclude_dirs)
    with tempfile.TemporaryDirectory(prefix='auditctl-index-') as temp:
        probe = git(root, ['rev-parse', '--show-toplevel'])
        repository = probe.returncode == 0
        prefix = []
        if not repository:
            subprocess.run([GIT_BINARY, '-c', 'init.templateDir=', 'init', '-q', temp], check=True)
            prefix = ['--git-dir=' + temp + '/.git', '--work-tree=' + str(root)]
        stages = git(root, [*prefix, 'ls-files', '--stage', '-z', '--', '.'])
        if stages.returncode:
            raise ValueError(stages.stderr.decode(errors='replace'))
        submodules = {record.split(b'\t', 1)[1].decode('utf8', errors='strict') for record in stages.stdout.split(b'\0') if record.startswith(b'160000 ')}
        excluded_submodules = {path for path in submodules if any(part in exclude_dirs for part in path.split('/'))}
        if submodules - excluded_submodules:
            raise ValueError('Submodules are not supported; select a workspace without submodules')
        candidates = git(root, [*prefix, 'ls-files', '--cached', '--others', '--exclude-standard', '-z', '--', '.'])
        if candidates.returncode:
            raise ValueError(candidates.stderr.decode(errors='replace'))
        paths = sorted(set(p for p in candidates.stdout.split(b'\0') if p))
        ignored = git(root, [*prefix, 'check-ignore', '--no-index', '--stdin', '-z'], input=b'\0'.join(paths) + (b'\0' if paths else b''))
        if ignored.returncode not in (0, 1):
            raise ValueError(ignored.stderr.decode(errors='replace'))
        ignored_paths = set(ignored.stdout.split(b'\0'))
        manifest, files, skipped = [], [], []
        total = 0
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for raw in paths:
                path = raw.decode('utf8', errors='strict')
                if path in excluded_submodules or raw in ignored_paths or excluded(path, extra, exclude_dirs):
                    skipped.append({'path': path, 'reason': 'excluded'})
                    continue
                try:
                    data = safe_read(root_fd, path, max_total - total)
                except WorkspaceLimitExceeded as error:
                    raise ValueError(f'Workspace exceeds {max_workspace_mib} MiB total size budget at {path!r}; increase --max-workspace-mib or narrow the workspace') from error
                except FileNotFoundError:
                    skipped.append({'path': path, 'reason': 'deleted'})
                    continue
                except OSError as error:
                    raise ValueError('Cannot safely snapshot ' + repr(path) + ': symlinks and special files are not supported') from error
                total += len(data)
                if total > max_total:
                    raise ValueError(f'Workspace exceeds {max_workspace_mib} MiB at {path!r}; use --max-workspace-mib 128 or narrow the workspace')
                if len(manifest) >= MAX_FILES:
                    raise ValueError('Workspace exceeds 10000 files; narrow the workspace')
                manifest.append({'path': path, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
                if include_data:
                    files.append({'path': path, 'data': base64.b64encode(data).decode('ascii')})
        finally:
            os.close(root_fd)
        commit = git(root, ['rev-parse', 'HEAD']) if repository else None
        dirty = git(root, ['status', '--porcelain', '-z', '--', '.']) if repository else None
        result = {'manifest': {'workspace': str(root), 'repo': root.name,
                             'snapshot_sha256': hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
                             'source_ref': commit.stdout.decode().strip() if commit and commit.returncode == 0 else None,
                             'dirty': bool(dirty.stdout) if dirty else None, 'files': manifest, 'total_bytes': total,
                             'exclude_dirs': sorted(exclude_dirs),
                             'limits': {'max_workspace_mib': max_workspace_mib, 'max_file_bytes': None, 'max_files': MAX_FILES},
                             'skipped': skipped}, 'files': files}
        if len(json.dumps(result['manifest']).encode()) > 4 * 1024 * 1024:
            raise ValueError('Snapshot manifest exceeds 4 MiB; narrow the workspace')
        return result


if __name__ == '__main__':
    try:
        request = json.load(sys.stdin)
        print(json.dumps(snapshot(request['workspace'], request.get('exclude', []), request.get('include_data', True), request.get('max_workspace_mib', DEFAULT_WORKSPACE_MIB), request.get('exclude_dirs', []))))
    except Exception as error:
        print('Snapshot failed: ' + str(error), file=sys.stderr)
        sys.exit(1)
