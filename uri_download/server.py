"""URI-list -> parallel Gfarm streams -> user-selected new Mac directory.

User-requested separate download service. No approval files or Planner/Executor.
The fixed SSH helper is an internal transport, not an Agent shell fallback.
Transient per-file failures are retried a bounded number of times; a failed batch
is retried into a new directory with retry_failed_downloads.
"""
from __future__ import annotations

import asyncio
import contextvars
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import time

from mcp.server.fastmcp import Context, FastMCP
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


# ssh's own exit status for connection and authentication failures.
SSH_TRANSPORT_FAILURE = 255
# The helper prints only an exception type name; never keep other remote or ssh text.
HELPER_FAILURE = re.compile(rb'^Gfarm URI helper failed: ([A-Za-z_][A-Za-z0-9_]{0,63})\r?$', re.M)
# Remote exception types that a later attempt may get past. ValueError (source
# changed, not a regular file, size mismatch) and permission errors are final.
EXPORT_RETRYABLE = frozenset({'TimeoutError', 'TimeoutExpired', 'RuntimeError', 'OSError',
                              'ConnectionError', 'ConnectionResetError', 'BrokenPipeError',
                              'KeyboardInterrupt'})
# A preflight RuntimeError usually means "not found or denied", so it is final.
INSPECT_RETRYABLE = frozenset({'TimeoutError', 'TimeoutExpired', 'ConnectionError',
                               'ConnectionResetError', 'BrokenPipeError', 'KeyboardInterrupt'})
SETTLE_SECONDS = 5
METADATA_MARGIN_SECONDS = 180
PROGRESS_SECONDS = 2
# Per-worker byte counter for progress notifications; streams call it per chunk.
BYTES_RECEIVED = contextvars.ContextVar('bytes_received', default=None)


class TransferError(Exception):
    """Classified failure. reason is a fixed local string; no remote text is kept."""

    def __init__(self, reason, retryable, *, exit_code=None, remote_error_type=None):
        super().__init__(reason)
        self.reason, self.retryable = reason, retryable
        self.exit_code, self.remote_error_type = exit_code, remote_error_type


class StreamEnded(Exception):
    """The remote side closed its output before the frame was complete."""


def now():
    return datetime.now(timezone.utc).isoformat()


def remote_error_type(diagnostic):
    found = HELPER_FAILURE.findall(diagnostic or b'')
    return found[-1].decode() if found else None


def classify_exit(code, diagnostic, retryable_types, reason):
    remote = remote_error_type(diagnostic)
    if remote is not None:
        return TransferError(f'remote helper failed ({remote})', remote in retryable_types,
                             exit_code=code, remote_error_type=remote)
    if code == SSH_TRANSPORT_FAILURE:
        return TransferError('ssh transport failed', True, exit_code=code)
    return TransferError(reason, False, exit_code=code)


def failure_info(error):
    """Receipt fields for a failure: type names and fixed reasons only."""
    if isinstance(error, TransferError):
        return {'error_type': 'TransferError', 'reason': error.reason, 'retryable': error.retryable,
                'exit_code': error.exit_code, 'remote_error_type': error.remote_error_type}
    return {'error_type': type(error).__name__, 'reason': None,
            'retryable': isinstance(error, (ConnectionError, TimeoutError)),
            'exit_code': None, 'remote_error_type': None}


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


async def settle(process, stderr_task):
    """After the remote closed its output, collect its exit status and bounded diagnostics."""
    try:
        async with asyncio.timeout(SETTLE_SECONDS):
            code = await process.wait()
            diagnostic = await stderr_task
    except (TimeoutError, ValueError):
        return process.returncode, b''
    return code, diagnostic


async def open_remote(request):
    socket = os.environ.get('SSH_AUTH_SOCK')
    if not socket:
        raise RuntimeError('local SSH agent unavailable')
    process = await asyncio.create_subprocess_exec(
        *SSH, REMOTE_COMMAND, stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, limit=c.STREAM_CHUNK,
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
        try:
            async with asyncio.timeout(900):
                raw, diagnostic = await asyncio.gather(bounded_read(process.stdout, c.JSON_LIMIT),
                                                       bounded_read(process.stderr, c.DIAGNOSTIC_LIMIT))
                code = await process.wait()
        except TimeoutError:
            raise TransferError('Gfarm preflight timed out', False) from None
        if code:
            raise classify_exit(code, diagnostic, INSPECT_RETRYABLE,
                                'Gfarm preflight failed; check connectivity, identity and file permissions')
        result = json.loads(raw)
        if result.get('protocol') != c.PROTOCOL or result.get('status') != 'READY_NO_TRANSFER':
            raise ValueError('unexpected helper response')
        return result
    finally:
        await stop_process(process)


async def stream_one(obj, dir_fd, filename, expected_sha=None):
    """Framed stream: header JSON, exactly size bytes, footer JSON. No payload in MCP.

    Raises TransferError with a retryable flag; the caller decides whether to retry.
    """
    size = obj['binding']['size_bytes']
    process = await open_remote({'operation': 'export', 'uri': obj['uri'], 'expected': obj})
    temporary = filename + '.partial'
    started = time.monotonic()
    timing = {}

    async def frame_line():
        raw = await process.stdout.readline()
        if not raw.endswith(b'\n'):
            raise StreamEnded()
        return json.loads(raw)

    async def receive():
        header = await frame_line()
        if (header.get('protocol') != c.PROTOCOL or header.get('uri') != obj['uri']
                or header.get('before') != obj or type(header.get('pid')) is not int):
            raise TransferError('unexpected stream header', False)
        counter = BYTES_RECEIVED.get()
        timing['body_started'] = time.monotonic()
        digest = hashlib.sha256()
        handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=dir_fd)
        with os.fdopen(handle, 'wb') as out:
            remaining = size
            while remaining:
                try:
                    async with asyncio.timeout(c.STALL_SECONDS):
                        raw = await process.stdout.read(min(c.STREAM_CHUNK, remaining))
                except TimeoutError:
                    raise TransferError('stream stalled', True) from None
                if not raw:
                    raise StreamEnded()
                out.write(raw)
                digest.update(raw)
                remaining -= len(raw)
                if counter is not None:
                    counter(len(raw))
            out.flush()
            os.fsync(out.fileno())
        timing['body_ended'] = time.monotonic()
        footer = await frame_line()
        if (footer.get('protocol') != c.PROTOCOL or footer.get('status') != 'PASS'
                or footer.get('uri') != obj['uri'] or footer.get('size_bytes') != size
                or footer.get('pid') != header['pid']
                or footer.get('started_at_utc') != header.get('started_at_utc')):
            raise TransferError('unexpected stream footer', False)
        if footer.get('after') != obj:
            raise TransferError('source metadata changed during transfer', False)
        if footer.get('sha256') != digest.hexdigest():
            raise TransferError('stream SHA mismatch', True)
        if expected_sha is not None and digest.hexdigest() != expected_sha:
            raise TransferError('download differs from supplied expected SHA-256', False)
        if await process.stdout.read(1):
            raise TransferError('unexpected trailing stream bytes', False)
        return footer

    tasks = [asyncio.create_task(receive()),
             asyncio.create_task(bounded_read(process.stderr, c.DIAGNOSTIC_LIMIT))]
    try:
        try:
            async with asyncio.timeout(c.transfer_seconds(size) + METADATA_MARGIN_SECONDS):
                footer, diagnostic = await asyncio.gather(*tasks)
                code = await process.wait()
        except StreamEnded:
            code, diagnostic = await settle(process, tasks[1])
            raise classify_exit(code, diagnostic, EXPORT_RETRYABLE, 'stream ended early') from None
        except TimeoutError:
            raise TransferError('transfer time budget exceeded', True) from None
        if code:
            raise classify_exit(code, diagnostic, EXPORT_RETRYABLE, 'remote stream failed')
        c.verify_file_at(dir_fd, temporary, footer['size_bytes'], footer['sha256'])
        # Publish without overwriting; only remove our successful staging link.
        os.link(temporary, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False)
        os.unlink(temporary, dir_fd=dir_fd)
        c.verify_file_at(dir_fd, filename, footer['size_bytes'], footer['sha256'])
        body_seconds = timing['body_ended'] - timing['body_started']
        return {'status': 'PASS', 'uri': obj['uri'], 'filename': filename,
                'size_bytes': footer['size_bytes'], 'sha256': footer['sha256'],
                'expected_sha256_verified': expected_sha is not None,
                'remote_stream_sha256_verified': True, 'source_metadata_unchanged': True,
                'source_before': obj, 'source_after': footer['after'],
                'remote_gfexport_pid': footer['pid'],
                'remote_started_at_utc': footer['started_at_utc'],
                'remote_ended_at_utc': footer['ended_at_utc'],
                'elapsed_seconds': time.monotonic() - started,
                'body_seconds': body_seconds,
                'throughput_bytes_per_second': round(size / body_seconds) if body_seconds > 0 else None}
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await stop_process(process)


class DownloadService:
    def __init__(self, inspector=inspect_remote, streamer=stream_one, roots=c.ALLOWED_MAC_ROOTS,
                 retry_delays=c.RETRY_DELAYS, sleep=asyncio.sleep, progress_seconds=PROGRESS_SECONDS):
        self.inspector, self.streamer, self.roots = inspector, streamer, roots
        self.retry_delays, self.sleep = tuple(retry_delays), sleep
        self.progress_seconds = progress_seconds
        self.lock = asyncio.Lock()
        self.current_destination = None

    def delay(self, failed_attempt):
        return self.retry_delays[min(failed_attempt, len(self.retry_delays)) - 1]

    def policy_info(self) -> dict:
        """Configured limits; not a remote connectivity test."""
        return {'profile': 'gfarm-uri-parallel-caller-permissions-20261222', 'additional_human_approval': False,
                'approval_files': False, 'caller': 'example-user', 'gfarm_roots': [c.GFARM_NAMESPACE_ROOT],
                'gfarm_path_allowlist_enforced': False,
                'authorization': 'current Gfarm caller permissions',
                'mac_destination_roots': list(self.roots), 'destination_must_be_new': True,
                'destination_parent_must_exist': True, 'max_files': c.MAX_FILES,
                'max_file_bytes': c.MAX_FILE_BYTES, 'max_total_bytes': c.MAX_TOTAL_BYTES,
                'parallelism_default': 4, 'parallelism_max': c.MAX_PARALLELISM,
                'parallelism_scope': 'per request; no cluster-global concurrency guarantee',
                'scheduling': 'largest file first; results keep request order',
                'progress_notifications': 'bytes received, when the client sends a progress token',
                'per_file_stream_timeout_seconds': c.TRANSFER_SECONDS,
                'per_file_stream_timeout_rule': {
                    'minimum_seconds': c.TRANSFER_SECONDS, 'maximum_seconds': c.MAX_TRANSFER_SECONDS,
                    'assumed_minimum_rate_bytes_per_second': c.MIN_TRANSFER_RATE},
                'stall_timeout_seconds': c.STALL_SECONDS,
                'gfarm_writes': False, 'overwrite': False, 'arbitrary_shell': False,
                'automatic_retry': True,
                'retry_scope': ('per file, transient failures only: ssh connection, stalled or timed-out '
                                'stream, remote Gfarm I/O; never integrity, changed-source or permission failures'),
                'max_attempts_default': c.DEFAULT_ATTEMPTS, 'max_attempts_max': c.MAX_ATTEMPTS,
                'retry_delays_seconds': list(self.retry_delays),
                'failed_batch_retry': 'retry_failed_downloads into a new directory; verified files are copied locally',
                'file_payload_in_mcp_response': False,
                'remote_disk_staging': False, 'mac_retrieval_included': True,
                'source_snapshot_atomic': False, 'passport_required': False,
                'remote_connectivity': 'not checked by policy_info'}

    async def _inspect(self, uris, parallelism):
        """Remote metadata preflight; retries only transport-level failures."""
        for attempt in range(1, c.DEFAULT_ATTEMPTS + 1):
            try:
                result = await self.inspector(uris, parallelism)
                break
            except asyncio.CancelledError:
                raise
            except Exception as error:
                if attempt == c.DEFAULT_ATTEMPTS or not failure_info(error)['retryable']:
                    raise
                await self.sleep(self.delay(attempt))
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
        return result

    async def preflight_downloads(self, uris: list[str], destination_dir: str,
                                  parallelism: int = 4,
                                  expected_sha256: dict[str, str] | None = None) -> dict:
        """Check URI list, new Mac destination, current Gfarm metadata and free space; no download."""
        expected = c.validate_request(uris, parallelism, expected_sha256)
        destination, parent = c.destination_parent(destination_dir, self.roots)
        started = time.monotonic()
        try:
            result = await self._inspect(uris, parallelism)
            c.check_space(parent, result['total_bytes'])
            return {**result, 'destination_dir': str(destination), 'parallelism': parallelism,
                    'files': [{'uri': uri, 'local_path': str(destination / c.local_name(i, uri)),
                               'expected_sha256': expected.get(uri)} for i, uri in enumerate(uris)],
                    'elapsed_seconds': time.monotonic() - started, 'file_body_transfers': 0}
        finally:
            os.close(parent)

    async def download_files(self, uris: list[str], destination_dir: str,
                             parallelism: int = 4,
                             expected_sha256: dict[str, str] | None = None,
                             max_attempts: int = c.DEFAULT_ATTEMPTS,
                             continue_on_failure: bool = False,
                             ctx: Context | None = None) -> dict:
        """Download requested URIs in parallel to a NEW Mac directory; no approval ID/JSON.

        Call only when the user requests download. Preserve the returned URI list.
        Each file is retried up to max_attempts (1..5, default 3) for transient transport
        failures only. By default the first final failure stops new transfers; set
        continue_on_failure to transfer the rest. A failed destination cannot be reused:
        call retry_failed_downloads with a new destination_dir instead.
        """
        c.validate_attempts(max_attempts)
        if type(continue_on_failure) is not bool:
            raise ValueError('continue_on_failure must be a boolean')
        if self.lock.locked():
            raise RuntimeError('another batch is running in this MCP session')
        async with self.lock:
            began = time.monotonic()
            checked = await self.preflight_downloads(uris, destination_dir, parallelism, expected_sha256)
            return await self._run_batch(
                uris, destination_dir, parallelism, expected_sha256 or {}, max_attempts,
                continue_on_failure, dict(enumerate(checked['objects'])), began,
                checked['elapsed_seconds'], {'preflight': checked}, report=progress_reporter(ctx))

    async def retry_failed_downloads(self, previous_destination_dir: str, destination_dir: str,
                                     parallelism: int = 4, max_attempts: int = c.DEFAULT_ATTEMPTS,
                                     continue_on_failure: bool = False,
                                     ctx: Context | None = None) -> dict:
        """Re-transfer, into a NEW directory, the files of an earlier batch that did not pass.

        Call only when the user asks to retry. Files that passed earlier are re-verified
        against their receipts (size and SHA-256) and copied locally instead of downloaded
        again; all others are preflighted and downloaded with the same local names. The
        earlier directory is only read. Works after FAIL, interruption or a crash.
        """
        c.validate_attempts(max_attempts)
        if type(continue_on_failure) is not bool:
            raise ValueError('continue_on_failure must be a boolean')
        if self.lock.locked():
            raise RuntimeError('another batch is running in this MCP session')
        async with self.lock:
            began = time.monotonic()
            previous = c.destination_parts(previous_destination_dir, self.roots)
            if previous_destination_dir == destination_dir:
                raise ValueError('choose a new destination_dir for the retry')
            previous_fd = c.open_directory(previous)
            try:
                info = os.fstat(previous_fd)
                if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    raise ValueError('previous destination is not a private batch directory')
                request = c.read_json_at(previous_fd, '_request.json')
                if not isinstance(request, dict):
                    raise ValueError('previous batch request is unreadable')
                uris = request.get('uris')
                expected = c.validate_request(uris, parallelism, request.get('expected_sha256') or None)
                state = self._batch_state(previous_fd)
                reused, pending = {}, []
                for index, uri in enumerate(uris):
                    receipt = self._reusable(previous_fd, index, uri, expected.get(uri))
                    if receipt is None:
                        pending.append(index)
                    else:
                        reused[index] = receipt
                if not pending:
                    return {'status': 'NOTHING_TO_RETRY', 'previous_destination_dir': previous_destination_dir,
                            'previous_batch_state': state, 'verified_count': len(reused),
                            'destination_created': False}
                _, parent = c.destination_parent(destination_dir, self.roots)
                os.close(parent)
                pending_uris = [uris[i] for i in pending]
                started = time.monotonic()
                checked = await self._inspect(pending_uris, parallelism)
                return await self._run_batch(
                    uris, destination_dir, parallelism, expected, max_attempts, continue_on_failure,
                    dict(zip(pending, checked['objects'])), began, time.monotonic() - started,
                    {'retry_of': previous_destination_dir, 'previous_batch_state': state,
                     'retried_uris': pending_uris, 'preflight': checked},
                    reused=reused, previous_fd=previous_fd, previous_dir=previous_destination_dir,
                    report=progress_reporter(ctx))
            finally:
                os.close(previous_fd)

    async def download_status(self, destination_dir: str, verify: bool = False) -> dict:
        """Read-only summary of a batch directory; no network and no Gfarm access.

        Shows per-file state (passed, failed, partial, not started or running), whether a
        retry is needed, and with verify=true re-checks passed files against their receipts.
        """
        if type(verify) is not bool:
            raise ValueError('verify must be a boolean')
        return await asyncio.to_thread(self._status, destination_dir, verify)

    def _status(self, destination_dir, verify):
        path = c.destination_parts(destination_dir, self.roots)
        fd = c.open_directory(path)
        try:
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ValueError('not a private batch directory')
            request = c.read_json_at(fd, '_request.json')
            if not isinstance(request, dict):
                raise ValueError('batch request is unreadable')
            uris = request.get('uris')
            expected = c.validate_request(uris, 1, request.get('expected_sha256') or None)
            files, counts = [], {}
            for index, uri in enumerate(uris):
                name = c.local_name(index, uri)
                entry = {'uri': uri, 'filename': name}
                try:
                    receipt = c.read_json_at(fd, f'{index + 1:04d}.receipt.json')
                except FileNotFoundError:
                    receipt = None
                except (OSError, ValueError):
                    receipt = False
                if receipt is None:
                    try:
                        os.stat(name + '.partial', dir_fd=fd, follow_symlinks=False)
                        entry['state'] = 'partial'
                    except FileNotFoundError:
                        entry['state'] = 'not_started_or_running'
                elif receipt is False or not isinstance(receipt, dict):
                    entry['state'] = 'receipt_unreadable'
                elif receipt.get('status') == 'PASS':
                    entry.update(state='passed', size_bytes=receipt.get('size_bytes'),
                                 attempts=receipt.get('attempts'))
                    if verify:
                        entry['verified'] = self._reusable(fd, index, uri, expected.get(uri)) is not None
                else:
                    entry.update(state='failed', reason=receipt.get('reason'),
                                 retryable=receipt.get('retryable'), attempts=receipt.get('attempts'))
                counts[entry['state']] = counts.get(entry['state'], 0) + 1
                files.append(entry)
            running = self.lock.locked() and self.current_destination == destination_dir
            not_passed = len(uris) - counts.get('passed', 0)
            if verify:
                not_passed += sum(1 for f in files if f.get('verified') is False)
            return {'destination_dir': destination_dir, 'batch_state': self._batch_state(fd),
                    'running_in_this_session': running, 'requested_count': len(uris),
                    'state_counts': counts, 'retry_of': request.get('retry_of'),
                    'retry_needed': not running and not_passed > 0,
                    'verified': verify, 'files': files}
        finally:
            os.close(fd)

    @staticmethod
    def _batch_state(fd):
        for name, state in (('_result.json', 'finished'), ('_interrupted.json', 'interrupted')):
            try:
                os.stat(name, dir_fd=fd, follow_symlinks=False)
                return state
            except FileNotFoundError:
                pass
        return 'unknown (no _result.json or _interrupted.json)'

    @staticmethod
    def _reusable(fd, index, uri, expected_sha):
        """The earlier PASS receipt if its file is still intact, else None (download again)."""
        name = c.local_name(index, uri)
        try:
            receipt = c.read_json_at(fd, f'{index + 1:04d}.receipt.json')
        except (OSError, ValueError):  # missing, unsafe or unreadable: download again
            return None
        if (not isinstance(receipt, dict) or receipt.get('status') != 'PASS'
                or receipt.get('uri') != uri or receipt.get('filename') != name
                or type(receipt.get('size_bytes')) is not int
                or not isinstance(receipt.get('sha256'), str) or not c.SHA.fullmatch(receipt['sha256'])):
            return None
        if expected_sha is not None and receipt['sha256'] != expected_sha:
            return None
        try:
            c.verify_file_at(fd, name, receipt['size_bytes'], receipt['sha256'])
        except (OSError, ValueError):
            return None
        return receipt

    async def _run_batch(self, uris, destination_dir, parallelism, expected, max_attempts,
                         continue_on_failure, objects, began, preflight_seconds, request_extra,
                         reused=None, previous_fd=None, previous_dir=None, report=None):
        """Create the new directory, copy reused files, then stream objects (index -> preflight)."""
        reused = reused or {}
        transfer_bytes = sum(o['binding']['size_bytes'] for o in objects.values())
        reused_bytes = sum(r['size_bytes'] for r in reused.values())
        destination, parent = c.destination_parent(destination_dir, self.roots)
        try:
            c.check_space(parent, transfer_bytes + reused_bytes)
            os.mkdir(destination.name, mode=0o700, dir_fd=parent)
            dir_fd = os.open(destination.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        finally:
            os.close(parent)
        pin = os.fstat(dir_fd)
        results = [None] * len(uris)
        # Largest first shortens the batch: a big file never starts last on an idle pool.
        order = sorted(objects, key=lambda i: (-objects[i]['binding']['size_bytes'], i))
        cursor = running = maximum = 0
        stop = False
        tasks = []
        total_bytes = transfer_bytes + reused_bytes
        progress = {'done': 0, 'inflight': {}, 'reported': -1}

        def record(index, result):
            results[index] = result
            c.write_json_at(dir_fd, f'{index + 1:04d}.receipt.json', result)

        def progress_value():
            return min(total_bytes, progress['done'] + sum(progress['inflight'].values()))

        async def send_progress(final=False):
            value = total_bytes if final else progress_value()
            if report is not None and value > progress['reported']:
                progress['reported'] = value
                passed = sum(1 for r in results if r and r['status'] == 'PASS')
                failed = sum(1 for r in results if r and r['status'] != 'PASS')
                await report(value, total_bytes, f'{passed}/{len(uris)} files done, {failed} failed')

        async def ticker():
            while True:
                await asyncio.sleep(self.progress_seconds)
                await send_progress()

        async def transfer(index):
            obj = objects[index]
            name = c.local_name(index, obj['uri'])
            errors = []

            def count(n):
                progress['inflight'][index] = progress['inflight'].get(index, 0) + n

            def failure(attempt):
                return {'status': 'FAIL', 'uri': obj['uri'], 'filename': name, **errors[-1],
                        'attempts': attempt, 'attempt_errors': errors,
                        'partial_file_may_exist': True,
                        'partial_path': str(destination / (name + '.partial'))}

            for attempt in range(1, max_attempts + 1):
                if attempt > 1:
                    await self.sleep(self.delay(attempt - 1))
                    if stop:  # another file ended the batch while this one waited
                        return failure(attempt - 1)
                    try:  # our own staging file from the failed attempt, in our new 0700 directory
                        os.unlink(name + '.partial', dir_fd=dir_fd)
                    except FileNotFoundError:
                        pass
                token = BYTES_RECEIVED.set(count)
                try:
                    result = await self.streamer(obj, dir_fd, name, expected.get(obj['uri']))
                    if result.get('status') != 'PASS' or result.get('uri') != obj['uri']:
                        raise ValueError('streamer response mismatch')
                except asyncio.CancelledError:
                    raise
                except Exception as error:
                    errors.append(failure_info(error))
                    if errors[-1]['retryable'] and attempt < max_attempts and not stop:
                        continue
                    return failure(attempt)
                finally:
                    BYTES_RECEIVED.reset(token)
                    progress['inflight'].pop(index, None)
                progress['done'] += obj['binding']['size_bytes']
                result.update(local_path=str(destination / name), attempts=attempt, attempt_errors=errors)
                return result

        async def worker():
            nonlocal cursor, stop, running, maximum
            while not stop and cursor < len(order):
                index = order[cursor]
                cursor += 1
                running += 1
                maximum = max(maximum, running)
                try:
                    result = await transfer(index)
                finally:
                    running -= 1
                if result['status'] != 'PASS' and not continue_on_failure:
                    stop = True
                record(index, result)

        progress_task = None
        self.current_destination = destination_dir
        try:
            c.write_json_at(dir_fd, '_request.json', {
                'uris': uris, 'destination_dir': destination_dir, 'parallelism': parallelism,
                'max_attempts': max_attempts, 'continue_on_failure': continue_on_failure,
                'started_at_utc': now(), 'expected_sha256': expected, **request_extra})
            for index, receipt in sorted(reused.items()):
                name = receipt['filename']
                try:
                    c.copy_verified_at(previous_fd, name, dir_fd, receipt['size_bytes'], receipt['sha256'])
                    result = {**receipt, 'local_path': str(destination / name),
                              'reused_from_previous_batch': True,
                              'previous_local_path': str(Path(previous_dir) / name), 'attempts': 0}
                except Exception as error:
                    result = {'status': 'FAIL', 'uri': uris[index], 'filename': name, **failure_info(error),
                              'reason': 'earlier download could not be reused', 'attempts': 0}
                    stop = stop or not continue_on_failure
                else:
                    progress['done'] += receipt['size_bytes']
                record(index, result)
            if report is not None:
                progress_task = asyncio.create_task(ticker())
            transfer_began = time.monotonic()
            tasks = [asyncio.create_task(worker()) for _ in range(min(parallelism, len(order)))]
            await asyncio.gather(*tasks)
            transfer_seconds = time.monotonic() - transfer_began
            if progress_task is not None:
                progress_task.cancel()
                await asyncio.gather(progress_task, return_exceptions=True)
            current = destination.stat(follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (pin.st_dev, pin.st_ino):
                raise ValueError('destination path changed during transfer')
            good = [r for r in results if r and r['status'] == 'PASS']
            for item in good:
                c.verify_file_at(dir_fd, item['filename'], item['size_bytes'], item['sha256'])
            failed = [r for r in results if r and r['status'] != 'PASS']
            transferred = [r for r in good if not r.get('reused_from_previous_batch')]
            transferred_bytes = sum(r['size_bytes'] for r in transferred)
            not_started = [uris[i] for i in sorted(order[cursor:])]
            status = 'FAIL' if failed or not_started else 'PASS'
            receipt = {'status': status, 'destination_dir': destination_dir,
                       'files': [r for r in results if r is not None],
                       'not_started': not_started, 'requested_count': len(uris),
                       'downloaded_count': len(good), 'downloaded_bytes': sum(r['size_bytes'] for r in good),
                       'transferred_count': len(transferred), 'transferred_bytes': transferred_bytes,
                       'reused_count': len(good) - len(transferred),
                       'failed_count': len(failed),
                       'retryable_failed_count': sum(1 for r in failed if r.get('retryable')),
                       'retried_file_count': sum(1 for r in results if r and r.get('attempts', 0) > 1),
                       'parallelism': parallelism, 'max_inflight_streams': maximum,
                       'max_attempts': max_attempts, 'continue_on_failure': continue_on_failure,
                       'scheduling': 'largest_first',
                       'throughput_bytes_per_second': (round(transferred_bytes / transfer_seconds)
                                                       if transferred and transfer_seconds > 0 else None),
                       'preflight_seconds': preflight_seconds,
                       'total_seconds': time.monotonic() - began, 'finished_at_utc': now(),
                       'mac_retrieval_included': True, 'gfarm_writes': False,
                       'receipt': str(destination / '_result.json')}
            if previous_dir is not None:
                receipt['retry_of'] = previous_dir
            if status == 'FAIL':
                receipt['retry_with'] = {'tool': 'retry_failed_downloads',
                                         'previous_destination_dir': destination_dir,
                                         'destination_dir': 'a new directory'}
            c.write_json_at(dir_fd, '_result.json', receipt)
            if status == 'PASS':
                await send_progress(final=True)
            return receipt
        except BaseException as error:
            for task in [*tasks, progress_task]:
                if task is not None:
                    task.cancel()
            await asyncio.gather(*[t for t in [*tasks, progress_task] if t is not None], return_exceptions=True)
            c.write_json_at(dir_fd, '_interrupted.json', {
                'status': 'INTERRUPTED_OR_UNCERTAIN', 'error_type': type(error).__name__,
                'results_observed': results, 'not_started': [uris[i] for i in sorted(order[cursor:])],
                'started_without_result': [uris[i] for i in sorted(order[:cursor]) if results[i] is None],
                'total_seconds': time.monotonic() - began,
                'retry_with': {'tool': 'retry_failed_downloads', 'previous_destination_dir': destination_dir}})
            raise
        finally:
            self.current_destination = None
            os.close(dir_fd)


def progress_reporter(ctx):
    """MCP progress notifications; advisory, so a closed client never fails a transfer."""
    if ctx is None:
        return None

    async def report(progress, total, message):
        try:
            await ctx.report_progress(progress, total, message)
        except Exception:
            pass

    return report


def main():
    service = DownloadService()
    server = FastMCP('Gfarm URI parallel download to Mac', instructions=(
        'Download user-requested canonical Gfarm URIs into the specified NEW Mac directory. '
        'No additional human approval ID or JSON is required. No Gfarm path allowlist is imposed; '
        'current Gfarm caller permissions still apply. policy_info lists the namespace, destination roots and limits. '
        'download_files rechecks metadata, then streams files in parallel (default 4, largest first) and verifies them. '
        'Transient per-file failures are retried inside the batch (max_attempts, default 3). '
        'Never call a transfer tool merely to test connectivity. Do not start another batch on your own after a failure: '
        'when the user asks to retry, call retry_failed_downloads with the failed directory and a NEW directory. '
        'download_status reads a batch directory without network access. '
        'No upload/delete/overwrite; no raw shell fallback. File payload is not returned to the Agent.'))
    from mcp.types import ToolAnnotations
    local = ToolAnnotations(readOnlyHint=True, idempotentHint=True, openWorldHint=False)
    remote = ToolAnnotations(readOnlyHint=True, idempotentHint=True, openWorldHint=True)
    # Transfers only create a new local directory; they never overwrite or touch Gfarm data.
    transfer = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False,
                               openWorldHint=True)
    server.tool(annotations=local)(service.policy_info)
    server.tool(annotations=remote)(service.preflight_downloads)
    server.tool(annotations=transfer)(service.download_files)
    server.tool(annotations=transfer)(service.retry_failed_downloads)
    server.tool(annotations=local)(service.download_status)
    server.run(transport='stdio')


if __name__ == '__main__':
    main()
