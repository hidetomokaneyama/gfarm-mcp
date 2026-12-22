"""Shared validation/protocol. No approval artifact or fixed file manifest."""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
from urllib.parse import urlsplit

PROTOCOL = 'gfarm-uri-stream-v1'
# No application-level path allowlist. Gfarm enforces the configured caller's
# permissions in remote.observe() and gfexport; this is not another identity.
GFARM_NAMESPACE_ROOT = 'gfarm:///'
ALLOWED_MAC_ROOTS = ('/opt/review-download/output',)
MAX_FILES = 100
MAX_FILE_BYTES = 256 * 1024**2
MAX_TOTAL_BYTES = 1024**3
MAX_PARALLELISM = 8
TRANSFER_SECONDS = 300            # minimum per-file stream budget
MIN_TRANSFER_RATE = 256 * 1024    # bytes/s assumed when the budget is sized from the file
MAX_TRANSFER_SECONDS = 3600
STALL_SECONDS = 120               # body bytes must keep arriving at least this often
STREAM_CHUNK = 1024 * 1024
DEFAULT_ATTEMPTS = 3
MAX_ATTEMPTS = 5
RETRY_DELAYS = (5, 20, 60, 120)   # seconds before attempts 2, 3, 4 and 5
METADATA_SECONDS = 30
JSON_LIMIT = 512 * 1024
DIAGNOSTIC_LIMIT = 64 * 1024
FREE_RESERVE = 16 * 1024**2
SHA = re.compile(r'[0-9a-f]{64}\Z')


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True) + '\n').encode()


def uri_parts(uri):
    if not isinstance(uri, str) or len(uri.encode()) > 4096:
        raise ValueError('URI must be a bounded string')
    if any(ord(c) < 32 or ord(c) == 127 for c in uri) or any(c in uri for c in ('%', '\\', '*', '[', ']')):
        raise ValueError('encoded/control/backslash URI is not supported')
    parsed = urlsplit(uri)
    if (parsed.scheme != 'gfarm' or parsed.netloc or parsed.query or parsed.fragment
            or uri != 'gfarm://' + parsed.path or not parsed.path.startswith('/')):
        raise ValueError('canonical gfarm:/// URI required')
    parts = parsed.path.split('/')[1:]
    if not parts or any(p in ('', '.', '..') for p in parts):
        raise ValueError('noncanonical URI path')
    return parts


def validate_request(uris, parallelism=4, expected_sha256=None):
    if type(parallelism) is not int or not 1 <= parallelism <= MAX_PARALLELISM:
        raise ValueError('parallelism must be 1..8')
    if not isinstance(uris, list) or not 1 <= len(uris) <= MAX_FILES:
        raise ValueError('provide 1..100 URIs')
    for uri in uris:
        uri_parts(uri)
    if len(set(uris)) != len(uris):
        raise ValueError('duplicate URI')
    expected = {} if expected_sha256 is None else expected_sha256
    if not isinstance(expected, dict) or not set(expected).issubset(uris):
        raise ValueError('expected SHA keys must be selected URIs')
    if any(not isinstance(v, str) or not SHA.fullmatch(v) for v in expected.values()):
        raise ValueError('expected SHA must be lowercase SHA-256')
    return dict(expected)


def transfer_seconds(size):
    """Per-file stream budget: at least TRANSFER_SECONDS, longer for large files, capped."""
    if type(size) is not int or size < 0:
        raise ValueError('size must be a non-negative integer')
    return min(MAX_TRANSFER_SECONDS, max(TRANSFER_SECONDS, math.ceil(size / MIN_TRANSFER_RATE)))


def validate_attempts(value):
    if type(value) is not int or not 1 <= value <= MAX_ATTEMPTS:
        raise ValueError('max_attempts must be 1..5')
    return value


def local_name(index, uri):
    # Prefix preserves uniqueness even on a case-insensitive Mac filesystem.
    name = uri_parts(uri)[-1].encode()[:160].decode('utf-8', 'ignore')
    return f'{index + 1:04d}-{name}'


def destination_parts(destination, allowed_roots=ALLOWED_MAC_ROOTS):
    if not isinstance(destination, str) or len(destination.encode()) > 4096:
        raise ValueError('absolute destination_dir required')
    if not destination.startswith('/') or any(ord(c) < 32 for c in destination):
        raise ValueError('absolute destination_dir required')
    parts = destination.split('/')[1:]
    if any(p in ('', '.', '..') for p in parts) or str(PurePosixPath(destination)) != destination:
        raise ValueError('noncanonical destination')
    roots = [r for r in allowed_roots if destination.startswith(r + '/')]
    if not roots:
        raise ValueError('destination outside configured Mac roots')
    root = max(roots, key=len)
    if any(p.startswith('.') for p in destination[len(root) + 1:].split('/')):
        raise ValueError('hidden destination directories are not supported')
    return Path(destination)


def open_directory(path):
    """Descriptor traversal; never follow symlinks in destination ancestors."""
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for name in Path(path).parts[1:]:
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
                raise ValueError('unsafe destination ancestor owner/mode')
        return fd
    except BaseException:
        os.close(fd)
        raise


def destination_parent(destination, allowed_roots=ALLOWED_MAC_ROOTS):
    path = destination_parts(destination, allowed_roots)
    fd = open_directory(path.parent)
    try:
        try:
            os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return path, fd
        raise ValueError('destination already exists; choose a new directory')
    except BaseException:
        os.close(fd)
        raise


def check_space(fd, size):
    info = os.fstatvfs(fd)
    if info.f_bavail * info.f_frsize < size + FREE_RESERVE:
        raise ValueError('insufficient destination free space')


def write_json_at(fd, name, value):
    handle = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    with os.fdopen(handle, 'wb') as out:
        out.write(json_bytes(value))
        out.flush()
        os.fsync(out.fileno())


def private_file(info, size=None):
    """A regular, single-link file owned by us and closed to group and others."""
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077
            and info.st_nlink == 1 and (size is None or info.st_size == size))


def read_json_at(fd, name, limit=JSON_LIMIT):
    """Read a receipt this service wrote earlier; refuse links and foreign or open files."""
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
    with os.fdopen(handle, 'rb') as inp:
        info = os.fstat(inp.fileno())
        if not private_file(info) or info.st_size > limit:
            raise ValueError('unsafe or oversized receipt')
        raw = inp.read(limit + 1)
    if len(raw) > limit:
        raise ValueError('unsafe or oversized receipt')
    return json.loads(raw)


def copy_verified_at(src_fd, name, dst_fd, size, sha):
    """Copy an earlier verified download into a new batch directory; never overwrite."""
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=src_fd)
    with os.fdopen(handle, 'rb') as inp:
        if not private_file(os.fstat(inp.fileno()), size):
            raise ValueError('unsafe or wrong-size earlier download')
        digest = hashlib.sha256()
        total = 0
        out_handle = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                             dir_fd=dst_fd)
        with os.fdopen(out_handle, 'wb') as out:
            while chunk := inp.read(STREAM_CHUNK):
                out.write(chunk)
                digest.update(chunk)
                total += len(chunk)
            out.flush()
            os.fsync(out.fileno())
    if total != size or digest.hexdigest() != sha:
        os.unlink(name, dir_fd=dst_fd)
        raise ValueError('earlier download changed; not reused')
    verify_file_at(dst_fd, name, size, sha)


def verify_file_at(fd, name, size, sha):
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
    with os.fdopen(handle, 'rb') as inp:
        before = os.fstat(inp.fileno())
        if not private_file(before, size):
            raise ValueError('unsafe or wrong-size downloaded file')
        digest = hashlib.file_digest(inp, 'sha256').hexdigest()
        after = os.fstat(inp.fileno())
        if (digest != sha or (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError('downloaded file changed or SHA mismatch')


def parse_stat(text):
    patterns = {
        'id': r'Inode:\s*(\d+)\s+Gen:\s*(\d+)',
        'type': r'Size:\s*(\d+)\s+Filetype:\s*([^\n]+)',
        'access': r'Mode:\s*\(([0-7]{4})\)\s+Uid:\s*\(([^)]+)\)\s+Gid:\s*\(([^)]+)\)',
        'mtime': r'^Modify:\s*(.+)$',
    }
    m = {k: re.search(v, text, re.M) for k, v in patterns.items()}
    if not all(m.values()):
        raise ValueError('incomplete gfstat result')
    return {'inode': int(m['id'][1]), 'generation': int(m['id'][2]),
            'size_bytes': int(m['type'][1]), 'file_type': m['type'][2].strip(),
            'mode': m['access'][1], 'owner': m['access'][2].strip(),
            'group': m['access'][3].strip(), 'mtime': m['mtime'][1].strip()}
