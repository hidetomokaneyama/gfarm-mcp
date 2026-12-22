"""Fixed SSH helper: inspect metadata or stream one gfexport to the Mac.

No remote file staging, approval workflow, shell execution, uploads or deletion.
Its input is bounded JSON on stdin, never interpolated into a shell command.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).absolute().parent))
import common as c

BINDIR = '/opt/gfarm/bin'


def now():
    return datetime.now(timezone.utc).isoformat()


def kill(process):
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=5)


def chunks(process, maximum, timeout):
    selector = selectors.DefaultSelector()
    total = diagnostic = 0
    deadline = time.monotonic() + timeout
    try:
        for pipe, label in ((process.stdout, 'out'), (process.stderr, 'err')):
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, label)
        while selector.get_map():
            if time.monotonic() > deadline:
                raise TimeoutError('Gfarm command timeout')
            for key, _ in selector.select(.1):
                raw = os.read(key.fileobj.fileno(), 65536)
                if not raw:
                    selector.unregister(key.fileobj)
                elif key.data == 'err':
                    diagnostic += len(raw)
                    if diagnostic > c.DIAGNOSTIC_LIMIT:
                        raise ValueError('Gfarm diagnostic limit exceeded')
                else:
                    total += len(raw)
                    if total > maximum:
                        raise ValueError('Gfarm output exceeds limit')
                    yield raw
        if process.wait(timeout=max(.01, deadline - time.monotonic())):
            raise RuntimeError('Gfarm command failed (not found, denied or unavailable)')
    finally:
        kill(process)
        selector.close()
        process.stdout.close()
        process.stderr.close()


def spawn(name, args):
    if name not in {'gfwhoami', 'gfstat', 'gfls', 'gfgetfacl', 'gfexport'}:
        raise ValueError('unsupported Gfarm command')
    env = {'PATH': '/usr/bin:/bin', 'HOME': '/home/example-user', 'USER': 'example-user',
           'LOGNAME': 'example-user', 'LANG': 'C', 'LC_ALL': 'C', 'GFARM_CONFIG_FILE': '/etc/gfarm2.conf'}
    return subprocess.Popen([BINDIR + '/' + name, *args], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            start_new_session=True, env=env)


def read(name, args):
    return b''.join(chunks(spawn(name, args), c.JSON_LIMIT, c.METADATA_SECONDS)).decode('utf-8', 'strict')


def identity():
    if os.getuid() != 1000 or os.geteuid() != 1000 or os.environ.get('SSH_AUTH_SOCK'):
        raise ValueError('requires personal UID1000; agent forwarding forbidden')
    if read('gfwhoami', []).strip() != 'example-user':
        raise ValueError('Gfarm identity differs from configured caller')


def observe(uri):
    parts = c.uri_parts(uri)
    ancestors = ['gfarm:///'] + ['gfarm:///' + '/'.join(parts[:i]) for i in range(1, len(parts))]
    for parent in ancestors:
        if c.parse_stat(read('gfstat', ['-l', parent]))['file_type'] != 'directory':
            raise ValueError('source ancestor is not a directory (symlinks forbidden)')
    first = c.parse_stat(read('gfstat', ['-l', uri]))
    if first['file_type'] != 'regular file' or first['size_bytes'] > c.MAX_FILE_BYTES:
        raise ValueError('not a bounded regular file')
    read('gfls', ['-E', '0', '-e', '-d', '-1', '--', uri])
    acl = read('gfgetfacl', [uri])
    last = c.parse_stat(read('gfstat', ['-l', uri]))
    if first != last:
        raise ValueError('source changed while inspecting')
    return {'uri': uri, 'binding': first, 'acl_sha256': hashlib.sha256(acl.encode()).hexdigest()}


def inspect_request(request):
    c.validate_request(request['uris'], request['parallelism'])
    identity()
    with ThreadPoolExecutor(max_workers=request['parallelism']) as pool:
        objects = list(pool.map(observe, request['uris']))
    total = sum(o['binding']['size_bytes'] for o in objects)
    if total > c.MAX_TOTAL_BYTES:
        raise ValueError('batch exceeds total byte limit')
    return {'protocol': c.PROTOCOL, 'status': 'READY_NO_TRANSFER', 'caller': 'example-user',
            'objects': objects, 'total_bytes': total, 'gfarm_writes': False}


def export_request(request, out):
    uri = request['uri']
    c.validate_request([uri], 1)
    identity()
    before = observe(uri)
    if before != request['expected']:
        raise ValueError('source differs from batch preflight')
    process = spawn('gfexport', [uri])
    started = now()
    digest = hashlib.sha256()
    total = 0
    try:
        out.write(c.json_bytes({'protocol': c.PROTOCOL, 'uri': uri, 'before': before,
                                'pid': process.pid, 'started_at_utc': started}))
        out.flush()
        for raw in chunks(process, before['binding']['size_bytes'],
                          c.transfer_seconds(before['binding']['size_bytes'])):
            out.write(raw)
            digest.update(raw)
            total += len(raw)
        ended = now()
        if total != before['binding']['size_bytes']:
            raise ValueError('source stream size mismatch')
        after = observe(uri)
        if before != after:
            raise ValueError('source binding or ACL changed around transfer')
        out.write(c.json_bytes({'protocol': c.PROTOCOL, 'status': 'PASS', 'uri': uri,
                               'size_bytes': total, 'sha256': digest.hexdigest(), 'after': after,
                               'pid': process.pid, 'started_at_utc': started, 'ended_at_utc': ended}))
        out.flush()
    finally:
        kill(process)


def main():
    def interrupted(signum, frame):
        raise KeyboardInterrupt('remote helper interrupted')
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    raw = sys.stdin.buffer.read(c.JSON_LIMIT + 1)
    if len(raw) > c.JSON_LIMIT:
        raise ValueError('request exceeds limit')
    request = json.loads(raw)
    if request.get('operation') == 'inspect' and set(request) == {'operation', 'uris', 'parallelism'}:
        sys.stdout.buffer.write(c.json_bytes(inspect_request(request)))
    elif request.get('operation') == 'export' and set(request) == {'operation', 'uri', 'expected'}:
        export_request(request, sys.stdout.buffer)
    else:
        raise ValueError('unsupported request')


if __name__ == '__main__':
    try:
        main()
    except BaseException as error:
        # Suppress credentials, native stderr, file bytes and arbitrary exception strings.
        print('Gfarm URI helper failed: ' + type(error).__name__, file=sys.stderr)
        raise SystemExit(1)
