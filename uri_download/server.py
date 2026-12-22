"""URI-list -> parallel Gfarm streams -> user-selected new Mac directory.

User-requested separate download service. No approval files or Planner/Executor.
The fixed SSH helper is an internal transport, not an Agent shell fallback.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import signal
import time

from mcp.server.fastmcp import FastMCP
import common as c

REMOTE = '/home/example-user/gfarm-download-helper'
REMOTE_COMMAND = ('/usr/bin/env -i PATH=/usr/bin:/bin HOME=/home/example-user USER=example-user '
                  'LOGNAME=example-user LANG=C LC_ALL=C GFARM_CONFIG_FILE=/etc/gfarm2.conf '
                  '/opt/gfarm-download/venv/bin/python -I -B ' + REMOTE + '/remote.py')
SSH = ['/usr/bin/ssh', '-T', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15',
       '-o', 'ConnectionAttempts=1', '-o', 'StrictHostKeyChecking=yes',
       '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes',
       '-o', 'ControlMaster=no', '-o', 'ControlPath=none',
       '-o', 'PermitLocalCommand=no', '-o', 'RequestTTY=no',
       '-o', 'UserKnownHostsFile=/opt/review-download/known_hosts',
       '-J', 'example-user@gateway.example.invalid', 'example-user@storage-client.example.invalid']


def now():
    return datetime.now(timezone.utc).isoformat()


async def bounded_read(stream, maximum):
    data = bytearray()
    while True:
        raw = await stream.read(min(65536, maximum + 1 - len(data)))
        if not raw:
            return bytes(data)
        data.extend(raw)
        if len(data) > maximum:
            raise ValueError('transport output exceeds limit')


async def stop_process(process):
    if process.returncode is None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        await process.wait()


async def open_remote(request):
    socket = os.environ.get('SSH_AUTH_SOCK')
    if not socket:
        raise RuntimeError('local SSH agent unavailable')
    process = await asyncio.create_subprocess_exec(
        *SSH, REMOTE_COMMAND, stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        start_new_session=True, env={'PATH': '/usr/bin:/bin', 'HOME': '/home/example-user',
                                     'SSH_AUTH_SOCK': socket})
    try:
        process.stdin.write(c.json_bytes(request))
        await process.stdin.drain()
        process.stdin.close()
        await process.stdin.wait_closed()
        return process
    except BaseException:
        await stop_process(process)
        raise


async def inspect_remote(uris, parallelism):
    process = await open_remote({'operation': 'inspect', 'uris': uris, 'parallelism': parallelism})
    try:
        async with asyncio.timeout(900):
            raw, _ = await asyncio.gather(bounded_read(process.stdout, c.JSON_LIMIT),
                                          bounded_read(process.stderr, c.DIAGNOSTIC_LIMIT))
            if await process.wait():
                raise RuntimeError('Gfarm preflight failed; check connectivity, identity and file permissions')
        result = json.loads(raw)
        if result.get('protocol') != c.PROTOCOL or result.get('status') != 'READY_NO_TRANSFER':
            raise ValueError('unexpected helper response')
        return result
    finally:
        await stop_process(process)


async def stream_one(obj, dir_fd, filename, expected_sha=None):
    """Framed stream: header JSON, exactly size bytes, footer JSON. No payload in MCP."""
    process = await open_remote({'operation': 'export', 'uri': obj['uri'], 'expected': obj})
    temporary = filename + '.partial'
    started = time.monotonic()

    async def receive():
        header = json.loads(await process.stdout.readline())
        if (header.get('protocol') != c.PROTOCOL or header.get('uri') != obj['uri']
                or header.get('before') != obj or type(header.get('pid')) is not int):
            raise ValueError('unexpected stream header')
        size = obj['binding']['size_bytes']
        digest = hashlib.sha256()
        handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=dir_fd)
        with os.fdopen(handle, 'wb') as out:
            remaining = size
            while remaining:
                raw = await process.stdout.read(min(65536, remaining))
                if not raw:
                    raise ValueError('incomplete file stream')
                out.write(raw)
                digest.update(raw)
                remaining -= len(raw)
            out.flush()
            os.fsync(out.fileno())
        footer = json.loads(await process.stdout.readline())
        if (footer.get('protocol') != c.PROTOCOL or footer.get('status') != 'PASS'
                or footer.get('uri') != obj['uri'] or footer.get('size_bytes') != size
                or footer.get('sha256') != digest.hexdigest() or footer.get('after') != obj
                or footer.get('pid') != header['pid']
                or footer.get('started_at_utc') != header.get('started_at_utc')):
            raise ValueError('stream footer, source metadata or SHA mismatch')
        if expected_sha is not None and digest.hexdigest() != expected_sha:
            raise ValueError('download differs from supplied expected SHA-256')
        if await process.stdout.read(1):
            raise ValueError('unexpected trailing stream bytes')
        return footer

    tasks = [asyncio.create_task(receive()),
             asyncio.create_task(bounded_read(process.stderr, c.DIAGNOSTIC_LIMIT))]
    try:
        async with asyncio.timeout(c.TRANSFER_SECONDS + 180):
            footer, _ = await asyncio.gather(*tasks)
            if await process.wait():
                raise RuntimeError('remote stream failed')
        c.verify_file_at(dir_fd, temporary, footer['size_bytes'], footer['sha256'])
        # Publish without overwriting; only remove our successful staging link.
        os.link(temporary, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False)
        os.unlink(temporary, dir_fd=dir_fd)
        c.verify_file_at(dir_fd, filename, footer['size_bytes'], footer['sha256'])
        return {'status': 'PASS', 'uri': obj['uri'], 'filename': filename,
                'size_bytes': footer['size_bytes'], 'sha256': footer['sha256'],
                'expected_sha256_verified': expected_sha is not None,
                'remote_stream_sha256_verified': True, 'source_metadata_unchanged': True,
                'source_before': obj, 'source_after': footer['after'],
                'remote_gfexport_pid': footer['pid'],
                'remote_started_at_utc': footer['started_at_utc'],
                'remote_ended_at_utc': footer['ended_at_utc'],
                'elapsed_seconds': time.monotonic() - started}
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await stop_process(process)


class DownloadService:
    def __init__(self, inspector=inspect_remote, streamer=stream_one, roots=c.ALLOWED_MAC_ROOTS):
        self.inspector, self.streamer, self.roots = inspector, streamer, roots
        self.lock = asyncio.Lock()

    def policy_info(self) -> dict:
        """Configured limits; not a remote connectivity test."""
        return {'profile': 'gfarm-uri-parallel-caller-permissions-20260911', 'additional_human_approval': False,
                'approval_files': False, 'caller': 'example-user', 'gfarm_roots': [c.GFARM_NAMESPACE_ROOT],
                'gfarm_path_allowlist_enforced': False,
                'authorization': 'current Gfarm caller permissions',
                'mac_destination_roots': list(self.roots), 'destination_must_be_new': True,
                'destination_parent_must_exist': True, 'max_files': c.MAX_FILES,
                'max_file_bytes': c.MAX_FILE_BYTES, 'max_total_bytes': c.MAX_TOTAL_BYTES,
                'parallelism_default': 4, 'parallelism_max': c.MAX_PARALLELISM,
                'parallelism_scope': 'per request; no cluster-global concurrency guarantee',
                'per_file_stream_timeout_seconds': c.TRANSFER_SECONDS,
                'gfarm_writes': False, 'overwrite': False, 'arbitrary_shell': False,
                'automatic_retry': False, 'file_payload_in_mcp_response': False,
                'remote_disk_staging': False, 'mac_retrieval_included': True,
                'source_snapshot_atomic': False, 'passport_required': False,
                'remote_connectivity': 'not checked by policy_info'}

    async def preflight_downloads(self, uris: list[str], destination_dir: str,
                                  parallelism: int = 4,
                                  expected_sha256: dict[str, str] | None = None) -> dict:
        """Check URI list, new Mac destination, current Gfarm metadata and free space; no download."""
        expected = c.validate_request(uris, parallelism, expected_sha256)
        destination, parent = c.destination_parent(destination_dir, self.roots)
        started = time.monotonic()
        try:
            result = await self.inspector(uris, parallelism)
            objects = result['objects']
            if (result.get('status') != 'READY_NO_TRANSFER' or result.get('caller') != 'example-user'
                    or [o['uri'] for o in objects] != uris):
                raise ValueError('preflight identity or URI list mismatch')
            sizes = [o['binding']['size_bytes'] for o in objects]
            if any(type(n) is not int or not 0 <= n <= c.MAX_FILE_BYTES for n in sizes):
                raise ValueError('invalid preflight sizes')
            if sum(sizes) != result['total_bytes'] or sum(sizes) > c.MAX_TOTAL_BYTES:
                raise ValueError('invalid batch total')
            if any(o['binding']['file_type'] != 'regular file' for o in objects):
                raise ValueError('only regular files are supported')
            c.check_space(parent, sum(sizes))
            return {**result, 'destination_dir': str(destination), 'parallelism': parallelism,
                    'files': [{'uri': uri, 'local_path': str(destination / c.local_name(i, uri)),
                               'expected_sha256': expected.get(uri)} for i, uri in enumerate(uris)],
                    'elapsed_seconds': time.monotonic() - started, 'file_body_transfers': 0}
        finally:
            os.close(parent)

    async def download_files(self, uris: list[str], destination_dir: str,
                             parallelism: int = 4,
                             expected_sha256: dict[str, str] | None = None) -> dict:
        """Download requested URIs in parallel to a NEW Mac directory; no approval ID/JSON.

        Call only when the user requests download. Preserve the returned URI list.
        A failed destination cannot be reused; never retry automatically.
        """
        if self.lock.locked():
            raise RuntimeError('another batch is running in this MCP session')
        async with self.lock:
            began = time.monotonic()
            checked = await self.preflight_downloads(uris, destination_dir, parallelism, expected_sha256)
            expected = expected_sha256 or {}
            destination, parent = c.destination_parent(destination_dir, self.roots)
            try:
                c.check_space(parent, checked['total_bytes'])
                os.mkdir(destination.name, mode=0o700, dir_fd=parent)
                dir_fd = os.open(destination.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            finally:
                os.close(parent)
            pin = os.fstat(dir_fd)
            results = [None] * len(uris)
            cursor = running = maximum = 0
            failed = False
            tasks = []

            async def worker():
                nonlocal cursor, failed, running, maximum
                while not failed and cursor < len(uris):
                    index = cursor
                    cursor += 1
                    obj = checked['objects'][index]
                    name = c.local_name(index, obj['uri'])
                    running += 1
                    maximum = max(maximum, running)
                    try:
                        result = await self.streamer(obj, dir_fd, name, expected.get(obj['uri']))
                        if result.get('status') != 'PASS' or result.get('uri') != obj['uri']:
                            raise ValueError('streamer response mismatch')
                        result['local_path'] = str(destination / name)
                    except BaseException as error:
                        failed = True
                        result = {'status': 'FAIL', 'uri': obj['uri'], 'filename': name,
                                  'error_type': type(error).__name__, 'partial_file_may_exist': True,
                                  'partial_path': str(destination / (name + '.partial')),
                                  'automatic_retry': False}
                        if isinstance(error, asyncio.CancelledError):
                            raise
                    finally:
                        running -= 1
                    results[index] = result
                    c.write_json_at(dir_fd, f'{index + 1:04d}.receipt.json', result)

            try:
                c.write_json_at(dir_fd, '_request.json', {'uris': uris, 'destination_dir': destination_dir,
                                    'parallelism': parallelism, 'started_at_utc': now(),
                                    'expected_sha256': expected, 'preflight': checked})
                tasks = [asyncio.create_task(worker()) for _ in range(min(parallelism, len(uris)))]
                await asyncio.gather(*tasks)
                current = destination.stat(follow_symlinks=False)
                if (current.st_dev, current.st_ino) != (pin.st_dev, pin.st_ino):
                    raise ValueError('destination path changed during transfer')
                good = [r for r in results if r and r['status'] == 'PASS']
                for item in good:
                    c.verify_file_at(dir_fd, item['filename'], item['size_bytes'], item['sha256'])
                receipt = {'status': 'FAIL' if failed else 'PASS', 'destination_dir': destination_dir,
                           'files': [r for r in results if r is not None],
                           'not_started': uris[cursor:], 'requested_count': len(uris),
                           'downloaded_count': len(good), 'downloaded_bytes': sum(r['size_bytes'] for r in good),
                           'parallelism': parallelism, 'max_inflight_streams': maximum,
                           'preflight_seconds': checked['elapsed_seconds'],
                           'total_seconds': time.monotonic() - began, 'finished_at_utc': now(),
                           'mac_retrieval_included': True, 'gfarm_writes': False,
                           'receipt': str(destination / '_result.json')}
                c.write_json_at(dir_fd, '_result.json', receipt)
                return receipt
            except BaseException as error:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                c.write_json_at(dir_fd, '_interrupted.json', {
                    'status': 'INTERRUPTED_OR_UNCERTAIN', 'error_type': type(error).__name__,
                    'results_observed': results, 'not_started': uris[cursor:],
                    'started_without_result': [uris[i] for i in range(cursor) if results[i] is None],
                    'total_seconds': time.monotonic() - began, 'automatic_retry': False})
                raise
            finally:
                os.close(dir_fd)


def main():
    service = DownloadService()
    server = FastMCP('Gfarm URI parallel download to Mac', instructions=(
        'Download user-requested canonical Gfarm URIs into the specified NEW Mac directory. '
        'No additional human approval ID or JSON is required. No Gfarm path allowlist is imposed; '
        'current Gfarm caller permissions still apply. policy_info lists the namespace, destination roots and limits. '
        'download_files rechecks metadata, then streams files in parallel (default 4) and verifies them. '
        'Never call a transfer tool merely to test connectivity. Do not retry failed batches automatically. '
        'No upload/delete/overwrite; no raw shell fallback. File payload is not returned to the Agent.'))
    server.tool()(service.policy_info)
    server.tool()(service.preflight_downloads)
    server.tool()(service.download_files)
    server.run(transport='stdio')


if __name__ == '__main__':
    main()
