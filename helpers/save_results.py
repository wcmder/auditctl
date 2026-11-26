"""Create a fresh result directory through no-follow directory descriptors."""
import base64
import hashlib
import json
import os
import sys

NAMES = {'run-metadata.json', 'architecture.md', 'coverage-ledger.json', 'findings.json', 'REPORT.md', 'FINDINGS-DETAIL.md', 'NEEDS-VALIDATION.md', 'job.json', 'manifest.json', 'runtime-lock.json', 'audit-evidence.json', 'validation.json', 'events.jsonl', 'checks.jsonl', 'checkpoint.json'}


def save(request):
    target = request['target']
    if not os.path.isabs(target):
        raise ValueError('Absolute result path required')
    parts = target.split('/')[1:]
    if any(part in ('', '.', '..') for part in parts):
        raise ValueError('Unsafe result path')
    entries = []
    seen = set()
    for item in request['files']:
        if item['name'] not in NAMES or item['name'] in seen:
            raise ValueError('Unsafe result filename')
        seen.add(item['name'])
        data = base64.b64decode(item['data'], validate=True)
        if len(data) > 8 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != item['sha256']:
            raise ValueError('Invalid result content')
        entries.append((item['name'], data))
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            try:
                os.mkdir(part, mode=0o700, dir_fd=fd)
            except FileExistsError:
                pass
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        os.mkdir(parts[-1], mode=0o700, dir_fd=fd)  # Exclusive; no merges or overwrites.
        root = os.open(parts[-1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        try:
            for name, data in entries:
                leaf = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=root)
                with os.fdopen(leaf, 'wb') as stream:
                    stream.write(data)
        finally:
            os.close(root)
    finally:
        os.close(fd)


if __name__ == '__main__':
    try:
        save(json.load(sys.stdin))
    except Exception as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
