"""Offline tests. Fake bytes/processes only; never call a Gfarm server."""
import asyncio
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import AsyncMock, call, patch

sys.path.insert(0, str(Path(__file__).absolute().parent))
import common as c
import remote
import server

ROOT = Path(__file__).resolve().parent
URI = 'gfarm:///shared/research/test.json'
FORMER_DEMO_ROOT = 'gfarm:///home/example-project/prior-demo'
DATA = b'fake test data\x00\n'
DIGEST = hashlib.sha256(DATA).hexdigest()


def observed(uri=URI, size=len(DATA)):
    return {'uri': uri, 'binding': {'inode': 1, 'generation': 2, 'size_bytes': size,
            'file_type': 'regular file', 'owner': 'example-user', 'group': 'test',
            'mode': '0644', 'mtime': '2026-09-11 00:00:00 +0000'}, 'acl_sha256': 'a' * 64}


class ValidationTests(unittest.TestCase):
    def test_valid_uri_and_variable_count(self):
        for n in (1, 13, 30, 100):
            uris = [URI + str(i) for i in range(n)]
            self.assertEqual(c.validate_request(uris, 4), {})

    def test_canonical_uris_anywhere_in_gfarm_namespace(self):
        uris = [
            FORMER_DEMO_ROOT + '/machine-learning/test.json',
            FORMER_DEMO_ROOT + '0/machine-learning/test.json',
            'gfarm:///home/example-project/other-project/result.dat',
            'gfarm:///home/another-user/readable/output.dat',
            'gfarm:///shared/project/results/解析.json',
            'gfarm:///root-level-file.dat',
        ]
        self.assertEqual(c.validate_request(uris, 4), {})
        for uri in uris:
            with self.subTest(uri=uri):
                self.assertTrue(c.uri_parts(uri))

    def test_invalid_uris(self):
        for uri in ('gfarm:/file', 'gfarm://host/path', URI + '/..', URI + '//x',
                    URI + '?query', URI + '#fragment', URI + '%2f..', URI + '\\x',
                    URI + '\n', URI + '/.', URI + '*', URI + '[1]',
                    'file:///tmp/data', 'gfarm:///', 'gfarm:////file'):
            with self.subTest(uri=uri), self.assertRaises(ValueError):
                c.validate_request([uri])

    def test_duplicate_empty_excess(self):
        for uris in ([], [URI, URI], [URI + str(i) for i in range(101)]):
            with self.assertRaises(ValueError):
                c.validate_request(uris)

    def test_parallelism(self):
        for value in (0, 9, True, 1.5, '4'):
            with self.assertRaises(ValueError):
                c.validate_request([URI], value)
        c.validate_request([URI], 8)

    def test_sha_scope(self):
        self.assertEqual(c.validate_request([URI], 4, {URI: DIGEST}), {URI: DIGEST})
        for value in ({URI: 'wrong'}, {URI + '2': DIGEST}, []):
            with self.assertRaises(ValueError):
                c.validate_request([URI], 4, value)

    def test_name_collision_and_unicode(self):
        self.assertNotEqual(c.local_name(0, URI), c.local_name(1, URI))
        self.assertLess(len(c.local_name(0, URI + 'あ' * 100).encode()), 200)

    def test_destination_reject(self):
        for dest in ('/tmp/data', '/opt/review-download/output', '/opt/review-download/output2/data',
                     '/opt/review-download/output/.git/x', '/opt/review-download/output/a/../x',
                     '/opt/review-download/output//x', 'relative', '/opt/review-download/output/data/'):
            with self.assertRaises(ValueError):
                c.destination_parts(dest)

    def test_stat_parser(self):
        text = 'Inode: 12 Gen: 3\nSize: 14 Filetype: regular file\nMode: (0644) Uid: (example-user) Gid: (test)\nModify: 2026-09-11 00:00:00 +0000\n'
        result = c.parse_stat(text)
        self.assertEqual(result['inode'], 12)
        self.assertEqual(result['size_bytes'], 14)
        with self.assertRaises(ValueError):
            c.parse_stat('unrecognized')

    def test_remote_reject_before_gfarm(self):
        with patch.object(remote, 'identity') as identity:
            with self.assertRaises(ValueError):
                remote.inspect_request({'uris': ['gfarm://host/outside'], 'parallelism': 4})
            identity.assert_not_called()

    def test_transfer_budget_scales_with_size(self):
        self.assertEqual(c.transfer_seconds(0), c.TRANSFER_SECONDS)
        self.assertEqual(c.transfer_seconds(c.MAX_FILE_BYTES), 1024)
        self.assertEqual(c.transfer_seconds(10**12), c.MAX_TRANSFER_SECONDS)
        for value in (-1, 1.5, True, '1'):
            with self.assertRaises(ValueError):
                c.transfer_seconds(value)

    def test_attempt_limits(self):
        for value in (1, 3, 5):
            self.assertEqual(c.validate_attempts(value), value)
        for value in (0, 6, True, 2.0, '3'):
            with self.assertRaises(ValueError):
                c.validate_attempts(value)

    def test_remote_export_budget_follows_file_size(self):
        big = observed(size=c.MAX_FILE_BYTES)
        budgets = []

        def chunks(process, maximum, timeout):
            budgets.append((maximum, timeout))
            raise TimeoutError('stop after recording the budget')

        process = types.SimpleNamespace(pid=1, poll=lambda: 0)
        with patch.object(remote, 'identity'), patch.object(remote, 'observe', return_value=big), \
                patch.object(remote, 'spawn', return_value=process), \
                patch.object(remote, 'chunks', side_effect=chunks):
            with self.assertRaises(TimeoutError):
                remote.export_request({'uri': URI, 'expected': big}, io.BytesIO())
        self.assertEqual(budgets, [(c.MAX_FILE_BYTES, c.transfer_seconds(c.MAX_FILE_BYTES))])

    def test_failure_classification_keeps_only_type_names(self):
        noise = b'ssh: connect to host storage-client.example.invalid port 22: Connection timed out\n'
        cases = ((1, b'Gfarm URI helper failed: TimeoutError\n', True, 'TimeoutError'),
                 (1, noise + b'Gfarm URI helper failed: RuntimeError\n', True, 'RuntimeError'),
                 (1, b'Gfarm URI helper failed: ValueError\n', False, 'ValueError'),
                 (255, noise, True, None), (1, noise, False, None), (1, b'', False, None))
        for code, diagnostic, retryable, remote_type in cases:
            with self.subTest(code=code, diagnostic=diagnostic):
                error = server.classify_exit(code, diagnostic, server.EXPORT_RETRYABLE, 'fixed reason')
                self.assertEqual((error.retryable, error.remote_error_type), (retryable, remote_type))
                self.assertNotIn('example.invalid', json.dumps(server.failure_info(error)))
        self.assertFalse(server.classify_exit(1, b'Gfarm URI helper failed: RuntimeError\n',
                                              server.INSPECT_RETRYABLE, 'x').retryable)
        self.assertTrue(server.failure_info(ConnectionResetError())['retryable'])
        self.assertFalse(server.failure_info(RuntimeError('denied'))['retryable'])

    def test_remote_export_reject_changed_binding(self):
        with patch.object(remote, 'identity'), patch.object(remote, 'observe', return_value=observed()), patch.object(remote, 'spawn') as spawn:
            with self.assertRaises(ValueError):
                remote.export_request({'uri': URI, 'expected': observed(size=999)}, io.BytesIO())
            spawn.assert_not_called()


def stat_text(file_type='regular file', size=len(DATA)):
    return (f'Inode: 12 Gen: 3\nSize: {size} Filetype: {file_type}\n'
            'Mode: (0644) Uid: (example-user) Gid: (test)\n'
            'Modify: 2026-09-11 00:00:00 +0000\n')


class RemoteAuthorizationTests(unittest.TestCase):
    def test_identity_accepts_only_configured_caller(self):
        with patch.object(remote.os, 'getuid', return_value=1000), \
                patch.object(remote.os, 'geteuid', return_value=1000), \
                patch.dict(remote.os.environ, {}, clear=True), \
                patch.object(remote, 'read', return_value='example-user\n') as read:
            remote.identity()
            read.assert_called_once_with('gfwhoami', [])

    def test_wrong_uid_or_agent_forwarding_rejected_before_gfarm(self):
        for uid, euid, environment in ((0, 1000, {}), (1000, 0, {}),
                                       (1000, 1000, {'SSH_AUTH_SOCK': '/fake/agent'})):
            with self.subTest(uid=uid, euid=euid, environment=environment), \
                    patch.object(remote.os, 'getuid', return_value=uid), \
                    patch.object(remote.os, 'geteuid', return_value=euid), \
                    patch.dict(remote.os.environ, environment, clear=True), \
                    patch.object(remote, 'read') as read:
                with self.assertRaises(ValueError):
                    remote.identity()
                read.assert_not_called()

    def test_wrong_gfarm_caller_rejected(self):
        with patch.object(remote.os, 'getuid', return_value=1000), \
                patch.object(remote.os, 'geteuid', return_value=1000), \
                patch.dict(remote.os.environ, {}, clear=True), \
                patch.object(remote, 'read', return_value='another-user\n'):
            with self.assertRaises(ValueError):
                remote.identity()

    def test_inspect_caller_denied_before_observation(self):
        with patch.object(remote, 'identity', side_effect=ValueError('identity denied')), \
                patch.object(remote, 'observe') as observe:
            with self.assertRaises(ValueError):
                remote.inspect_request({'uris': [URI], 'parallelism': 4})
            observe.assert_not_called()

    def test_read_permission_denial_prevents_export(self):
        def read(name, args):
            if name == 'gfstat':
                return stat_text('regular file' if args[-1] == URI else 'directory')
            if name == 'gfls':
                raise RuntimeError('read denied')
            self.fail('ACL/export must not be reached after read denial')

        with patch.object(remote, 'identity'), patch.object(remote, 'read', side_effect=read) as reader, \
                patch.object(remote, 'spawn') as spawn:
            with self.assertRaises(RuntimeError):
                remote.export_request({'uri': URI, 'expected': observed()}, io.BytesIO())
            self.assertIn(call('gfls', ['-E', '0', '-e', '-d', '-1', '--', URI]), reader.call_args_list)
            spawn.assert_not_called()

    def test_source_symlinks_and_nonregular_files_rejected(self):
        for denied_uri, file_type in ((URI, 'symbolic link'), (URI, 'directory'),
                                      (URI, 'fifo'), ('gfarm:///shared', 'symbolic link')):
            def read(name, args):
                self.assertEqual(name, 'gfstat')
                self.assertEqual(args[0], '-l')
                if args[-1] == denied_uri:
                    return stat_text(file_type)
                return stat_text('regular file' if args[-1] == URI else 'directory')

            with self.subTest(denied_uri=denied_uri, file_type=file_type), \
                    patch.object(remote, 'identity'), \
                    patch.object(remote, 'read', side_effect=read), \
                    patch.object(remote, 'spawn') as spawn:
                with self.assertRaises(ValueError):
                    remote.export_request({'uri': URI, 'expected': observed()}, io.BytesIO())
                spawn.assert_not_called()

    def test_global_namespace_still_checks_all_ancestors_and_read_permission(self):
        for uri in (URI, 'gfarm:///root-level-file.dat'):
            def read(name, args):
                if name == 'gfstat':
                    self.assertEqual(args[0], '-l')
                    return stat_text('regular file' if args[-1] == uri else 'directory')
                if name == 'gfls':
                    self.assertEqual(args, ['-E', '0', '-e', '-d', '-1', '--', uri])
                    return uri + '\n'
                if name == 'gfgetfacl':
                    self.assertEqual(args, [uri])
                    return 'user::r--\n'
                self.fail('unexpected Gfarm operation')

            with self.subTest(uri=uri), patch.object(remote, 'read', side_effect=read) as reader:
                result = remote.observe(uri)
                self.assertEqual(result['uri'], uri)
                self.assertEqual(result['binding']['file_type'], 'regular file')
                self.assertIn(call('gfstat', ['-l', 'gfarm:///']), reader.call_args_list)
                self.assertIn(call('gfls', ['-E', '0', '-e', '-d', '-1', '--', uri]), reader.call_args_list)
                self.assertIn(call('gfgetfacl', [uri]), reader.call_args_list)


class DestinationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='uri-destination-test-', dir=ROOT)
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_existing_directory_rejected(self):
        (self.root / 'exists').mkdir()
        with self.assertRaises(ValueError):
            c.destination_parent(str(self.root / 'exists'), [str(self.root)])

    def test_symlink_ancestor_rejected(self):
        (self.root / 'actual').mkdir()
        (self.root / 'link').symlink_to(self.root / 'actual')
        with self.assertRaises(OSError):
            c.destination_parent(str(self.root / 'link' / 'output'), [str(self.root)])

    def test_symlink_leaf_rejected(self):
        (self.root / 'link').symlink_to(self.root / 'missing')
        with self.assertRaises(ValueError):
            c.destination_parent(str(self.root / 'link'), [str(self.root)])

    def test_writable_ancestor_rejected(self):
        (self.root / 'writable').mkdir(mode=0o777)
        (self.root / 'writable').chmod(0o777)
        with self.assertRaises(ValueError):
            c.destination_parent(str(self.root / 'writable' / 'x'), [str(self.root)])

    def test_new_destination_parent(self):
        path, fd = c.destination_parent(str(self.root / 'new 日本語'), [str(self.root)])
        os.close(fd)
        self.assertFalse(path.exists())


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='uri-service-test-', dir=ROOT)
        self.root = Path(self.temp.name)
        self.destination = str(self.root / 'chosen output')
        self.active = self.maximum = 0

        async def inspect(uris, workers):
            return {'protocol': c.PROTOCOL, 'status': 'READY_NO_TRANSFER', 'caller': 'example-user',
                    'objects': [observed(uri) for uri in uris], 'total_bytes': len(uris) * len(DATA)}

        async def stream(obj, fd, name, expected):
            self.active += 1
            self.maximum = max(self.maximum, self.active)
            try:
                await asyncio.sleep(.015)
                out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
                with os.fdopen(out, 'wb') as f:
                    f.write(DATA)
                return {'status': 'PASS', 'uri': obj['uri'], 'filename': name,
                        'size_bytes': len(DATA), 'sha256': DIGEST}
            finally:
                self.active -= 1

        self.stream_ok = stream
        self.sleeps = []

        async def sleep(seconds):
            self.sleeps.append(seconds)

        self.inspector = AsyncMock(side_effect=inspect)
        self.streamer = AsyncMock(side_effect=stream)
        self.service = server.DownloadService(self.inspector, self.streamer, [str(self.root)], sleep=sleep)

    async def asyncTearDown(self):
        self.temp.cleanup()

    async def test_preflight_never_downloads_or_creates_directory(self):
        result = await self.service.preflight_downloads([URI], self.destination)
        self.assertEqual(result['file_body_transfers'], 0)
        self.assertFalse(Path(self.destination).exists())
        self.streamer.assert_not_called()

    async def test_policy_namespace_permissions_and_discovery_only(self):
        policy = self.service.policy_info()
        self.assertEqual(policy['gfarm_roots'], ['gfarm:///'])
        self.assertFalse(policy['gfarm_path_allowlist_enforced'])
        self.assertEqual(policy['authorization'], 'current Gfarm caller permissions')
        self.assertFalse(policy['passport_required'])
        self.assertFalse(policy['additional_human_approval'])
        self.assertFalse(policy['approval_files'])
        self.assertEqual(policy['remote_connectivity'], 'not checked by policy_info')
        self.inspector.assert_not_called()
        self.streamer.assert_not_called()

    async def test_direct_uri_download_without_catalog_or_passport(self):
        uris = ['gfarm:///home/another-user/readable/direct.bin',
                'gfarm:///shared/research/direct.bin', 'gfarm:///root-level-file.dat']
        result = await self.service.download_files(uris, self.destination)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(result['downloaded_count'], len(uris))
        self.inspector.assert_awaited_once_with(uris, 4)
        for index, item in enumerate(result['files']):
            self.assertEqual(item['uri'], uris[index])
            self.assertEqual(Path(item['local_path']).read_bytes(), DATA)
            self.assertIsNone(self.streamer.await_args_list[index].args[3])

    async def test_parallel_uris_and_selected_destination(self):
        uris = [URI + str(i) for i in range(9)]
        result = await self.service.download_files(uris, self.destination, 4)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(result['downloaded_count'], 9)
        self.assertEqual(self.maximum, 4)
        self.assertEqual([r['uri'] for r in result['files']], uris)
        self.assertTrue(all(Path(r['local_path']).read_bytes() == DATA for r in result['files']))
        self.assertFalse(self.service.policy_info()['additional_human_approval'])

    async def test_second_destination_reusable_service(self):
        await self.service.download_files([URI], self.destination)
        result = await self.service.download_files([URI], str(self.root / 'second'))
        self.assertEqual(result['status'], 'PASS')

    async def test_existing_destination_no_remote_call(self):
        Path(self.destination).mkdir()
        with self.assertRaises(ValueError):
            await self.service.download_files([URI], self.destination)
        self.inspector.assert_not_called()

    async def test_bad_uri_no_remote_call(self):
        with self.assertRaises(ValueError):
            await self.service.download_files(['gfarm://host/bad'], self.destination)
        self.inspector.assert_not_called()

    async def test_metadata_failure_no_destination(self):
        self.inspector.side_effect = RuntimeError('denied')
        with self.assertRaises(RuntimeError):
            await self.service.download_files([URI], self.destination)
        self.assertFalse(Path(self.destination).exists())

    async def test_low_space_no_download(self):
        with patch.object(c, 'check_space', side_effect=ValueError('space')):
            with self.assertRaises(ValueError):
                await self.service.download_files([URI], self.destination)
        self.streamer.assert_not_called()

    async def test_bad_returned_uri(self):
        self.inspector.return_value = {}
        self.inspector.side_effect = None
        self.inspector.return_value = {'status': 'READY_NO_TRANSFER', 'caller': 'example-user',
                                      'objects': [observed(URI + 'wrong')], 'total_bytes': len(DATA)}
        with self.assertRaises(ValueError):
            await self.service.download_files([URI], self.destination)

    async def test_failure_stops_new_work_and_preserves_receipt(self):
        self.streamer.side_effect = RuntimeError('fake transfer failure')
        result = await self.service.download_files([URI + str(i) for i in range(9)], self.destination, 1)
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(len(result['not_started']), 8)
        self.assertTrue(Path(result['receipt']).exists())
        with self.assertRaises(ValueError):
            await self.service.download_files([URI], self.destination)

    async def test_lock_refusal(self):
        async with self.service.lock:
            with self.assertRaises(RuntimeError):
                await self.service.download_files([URI], self.destination)
            with self.assertRaises(RuntimeError):
                await self.service.retry_failed_downloads(self.destination, str(self.root / 'again'))

    async def test_transient_failure_retried_then_passes(self):
        calls = {}

        async def stream(obj, fd, name, expected):
            calls[obj['uri']] = calls.get(obj['uri'], 0) + 1
            if calls[obj['uri']] == 1:
                os.close(os.open(name + '.partial', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd))
                raise server.TransferError('stream stalled', True)
            return await self.stream_ok(obj, fd, name, expected)

        self.streamer.side_effect = stream
        uris = [URI + str(i) for i in range(3)]
        result = await self.service.download_files(uris, self.destination, 2)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(result['retried_file_count'], 3)
        self.assertEqual(self.sleeps, [5, 5, 5])
        for item in result['files']:
            self.assertEqual(item['attempts'], 2)
            self.assertEqual(item['attempt_errors'][0]['reason'], 'stream stalled')
            self.assertFalse(Path(item['local_path'] + '.partial').exists())

    async def test_final_failure_not_retried(self):
        self.streamer.side_effect = server.TransferError('download differs from supplied expected SHA-256', False)
        result = await self.service.download_files([URI], self.destination)
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(self.streamer.await_count, 1)
        self.assertEqual(self.sleeps, [])
        failure = result['files'][0]
        self.assertEqual((failure['attempts'], failure['retryable']), (1, False))
        self.assertEqual(result['retry_with']['tool'], 'retry_failed_downloads')

    async def test_retry_attempts_are_bounded(self):
        self.streamer.side_effect = server.TransferError('ssh transport failed', True, exit_code=255)
        result = await self.service.download_files([URI], self.destination, max_attempts=3)
        self.assertEqual(self.streamer.await_count, 3)
        self.assertEqual(self.sleeps, [5, 20])
        self.assertEqual(result['files'][0]['attempts'], 3)
        self.assertEqual(result['retryable_failed_count'], 1)
        self.streamer.reset_mock()
        result = await self.service.download_files([URI], str(self.root / 'single'), max_attempts=1)
        self.assertEqual(self.streamer.await_count, 1)

    async def test_invalid_retry_options_no_remote_call(self):
        for value in (0, 6, True, '3'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                await self.service.download_files([URI], self.destination, max_attempts=value)
        with self.assertRaises(ValueError):
            await self.service.download_files([URI], self.destination, continue_on_failure='yes')
        self.inspector.assert_not_called()

    async def test_no_new_attempt_after_batch_stopped(self):
        uris = [URI + '0', URI + '1']

        async def stream(obj, fd, name, expected):
            if obj['uri'] == uris[0]:
                await asyncio.sleep(.01)
                raise server.TransferError('remote helper failed (ValueError)', False)
            raise server.TransferError('stream stalled', True)

        async def slow_sleep(seconds):
            self.sleeps.append(seconds)
            await asyncio.sleep(.05)

        self.streamer.side_effect = stream
        self.service.sleep = slow_sleep
        result = await self.service.download_files(uris, self.destination, 2)
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual([r['attempts'] for r in result['files']], [1, 1])
        self.assertEqual(self.streamer.await_count, 2)

    async def test_continue_on_failure_transfers_the_rest(self):
        uris = [URI + str(i) for i in range(5)]

        async def stream(obj, fd, name, expected):
            if obj['uri'] == uris[2]:
                raise server.TransferError('source metadata changed during transfer', False)
            return await self.stream_ok(obj, fd, name, expected)

        self.streamer.side_effect = stream
        result = await self.service.download_files(uris, self.destination, 1, continue_on_failure=True)
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual((result['downloaded_count'], result['failed_count']), (4, 1))
        self.assertEqual(result['not_started'], [])
        self.assertEqual([r['uri'] for r in result['files']], uris)

    async def test_largest_file_starts_first_results_keep_order(self):
        uris = [URI + str(i) for i in range(4)]
        sizes = {uris[0]: 10, uris[1]: 300, uris[2]: 20, uris[3]: 300}

        async def inspect(requested, workers):
            return {'protocol': c.PROTOCOL, 'status': 'READY_NO_TRANSFER', 'caller': 'example-user',
                    'objects': [observed(u, sizes[u]) for u in requested],
                    'total_bytes': sum(sizes[u] for u in requested)}

        self.inspector.side_effect = inspect
        result = await self.service.download_files(uris, self.destination, 1)
        started = [awaited.args[0]['uri'] for awaited in self.streamer.await_args_list]
        self.assertEqual(started, [uris[1], uris[3], uris[2], uris[0]])
        self.assertEqual([r['uri'] for r in result['files']], uris)
        self.assertEqual(result['scheduling'], 'largest_first')

    async def test_preflight_transport_failure_retried(self):
        original = self.inspector.side_effect
        calls = []

        async def dispatch(uris, workers):
            calls.append(uris)
            if len(calls) == 1:
                raise server.TransferError('ssh transport failed', True, exit_code=255)
            return await original(uris, workers)

        self.inspector.side_effect = dispatch
        result = await self.service.download_files([URI], self.destination)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(self.inspector.await_count, 2)
        self.assertEqual(self.sleeps, [5])

    async def test_progress_notifications_reach_total(self):
        reports = []

        class Ctx:
            async def report_progress(self, progress, total, message):
                reports.append((progress, total, message))

        self.service.progress_seconds = .005
        uris = [URI + str(i) for i in range(6)]
        result = await self.service.download_files(uris, self.destination, 2, ctx=Ctx())
        self.assertEqual(result['status'], 'PASS')
        values = [r[0] for r in reports]
        self.assertEqual(values, sorted(set(values)))
        self.assertEqual(reports[-1][:2], (len(uris) * len(DATA), len(uris) * len(DATA)))
        self.assertGreater(len(reports), 1)

    async def test_progress_failure_never_fails_transfer(self):
        class Broken:
            async def report_progress(self, *args):
                raise ConnectionResetError('client went away')

        self.service.progress_seconds = .005
        result = await self.service.download_files([URI + '0', URI + '1'], self.destination, ctx=Broken())
        self.assertEqual(result['status'], 'PASS')

    async def test_download_status_reads_without_network(self):
        uris = [URI + str(i) for i in range(3)]
        await self.failed_first_batch(uris, 1)
        (Path(self.destination) / c.local_name(2, uris[2])).write_bytes(b'Y' * len(DATA))
        status = await self.service.download_status(self.destination)
        self.assertEqual(status['state_counts'], {'passed': 2, 'failed': 1})
        self.assertTrue(status['retry_needed'])
        self.assertFalse(status['running_in_this_session'])
        checked = await self.service.download_status(self.destination, verify=True)
        self.assertEqual([f.get('verified') for f in checked['files']], [True, None, False])
        self.inspector.assert_not_called()
        self.streamer.assert_not_called()
        with self.assertRaises(ValueError):
            await self.service.download_status('/tmp/elsewhere')
        with self.assertRaises(ValueError):
            await self.service.download_status(self.destination, verify='yes')

    async def failed_first_batch(self, uris, bad_index, expected=None):
        async def stream(obj, fd, name, expected_sha):
            if obj['uri'] == uris[bad_index]:
                raise server.TransferError('remote helper failed (ValueError)', False)
            return await self.stream_ok(obj, fd, name, expected_sha)

        self.streamer.side_effect = stream
        result = await self.service.download_files(uris, self.destination, 2, expected,
                                                   continue_on_failure=True)
        self.assertEqual(result['status'], 'FAIL')
        self.streamer.side_effect = self.stream_ok
        self.streamer.reset_mock()
        self.inspector.reset_mock()
        return result

    async def test_retry_failed_downloads_reuses_verified_files(self):
        uris = [URI + str(i) for i in range(3)]
        first = await self.failed_first_batch(uris, 1, {uris[1]: DIGEST})
        retry_dir = str(self.root / 'retry 1')
        result = await self.service.retry_failed_downloads(self.destination, retry_dir)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual((result['reused_count'], result['transferred_count']), (2, 1))
        self.inspector.assert_awaited_once_with([uris[1]], 4)
        self.assertEqual(self.streamer.await_args.args[3], DIGEST)
        self.assertEqual(result['retry_of'], self.destination)
        for index, item in enumerate(result['files']):
            self.assertEqual(item['uri'], uris[index])
            self.assertEqual(Path(item['local_path']), Path(retry_dir) / c.local_name(index, uris[index]))
            self.assertEqual(Path(item['local_path']).read_bytes(), DATA)
        self.assertTrue(result['files'][0]['reused_from_previous_batch'])
        self.assertEqual(json.loads((Path(self.destination) / '0002.receipt.json').read_text())['status'], 'FAIL')
        self.assertEqual(first['files'][0]['local_path'], str(Path(self.destination) / c.local_name(0, uris[0])))
        request = json.loads((Path(retry_dir) / '_request.json').read_text())
        self.assertEqual((request['uris'], request['retried_uris']), (uris, [uris[1]]))
        again = await self.service.retry_failed_downloads(retry_dir, str(self.root / 'retry 2'))
        self.assertEqual(again['status'], 'NOTHING_TO_RETRY')
        self.assertFalse((self.root / 'retry 2').exists())

    async def test_retry_downloads_again_when_earlier_file_changed(self):
        uris = [URI + str(i) for i in range(3)]
        await self.service.download_files(uris, self.destination)
        changed = Path(self.destination) / c.local_name(2, uris[2])
        changed.write_bytes(b'X' * len(DATA))
        self.inspector.reset_mock()
        result = await self.service.retry_failed_downloads(self.destination, str(self.root / 'retry'))
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual((result['reused_count'], result['transferred_count']), (2, 1))
        self.inspector.assert_awaited_once_with([uris[2]], 4)

    async def test_retry_after_interruption_without_result_file(self):
        uris = [URI + str(i) for i in range(2)]
        await self.failed_first_batch(uris, 0)
        (Path(self.destination) / '_result.json').unlink()
        result = await self.service.retry_failed_downloads(self.destination, str(self.root / 'retry'))
        self.assertEqual(result['status'], 'PASS')
        request = json.loads((self.root / 'retry' / '_request.json').read_text())
        self.assertTrue(request['previous_batch_state'].startswith('unknown'))

    async def test_retry_rejects_unsafe_or_reused_directories(self):
        await self.failed_first_batch([URI + '0', URI + '1'], 1)
        with self.assertRaises(ValueError):
            await self.service.retry_failed_downloads(self.destination, self.destination)
        with self.assertRaises(ValueError):
            await self.service.retry_failed_downloads('/tmp/elsewhere', str(self.root / 'retry'))
        (self.root / 'exists').mkdir()
        with self.assertRaises(ValueError):
            await self.service.retry_failed_downloads(self.destination, str(self.root / 'exists'))
        (self.root / 'not a batch').mkdir(mode=0o700)
        with self.assertRaises(FileNotFoundError):
            await self.service.retry_failed_downloads(str(self.root / 'not a batch'), str(self.root / 'retry'))
        os.chmod(self.destination, 0o750)
        with self.assertRaises(ValueError):
            await self.service.retry_failed_downloads(self.destination, str(self.root / 'retry'))
        self.inspector.assert_not_called()
        self.streamer.assert_not_called()


class StreamTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='uri-stream-test-', dir=ROOT)
        self.root = Path(self.temp.name)
        self.fd = c.open_directory(self.root)
        self.obj = observed()
        self.header = {'protocol': c.PROTOCOL, 'uri': URI, 'before': self.obj,
                       'pid': 123, 'started_at_utc': 'test-start'}
        self.footer = {'protocol': c.PROTOCOL, 'uri': URI, 'status': 'PASS', 'after': self.obj,
                       'size_bytes': len(DATA), 'sha256': DIGEST, 'pid': 123,
                       'started_at_utc': 'test-start', 'ended_at_utc': 'test-end'}

    async def asyncTearDown(self):
        os.close(self.fd)
        self.temp.cleanup()

    async def run_stream(self, payload=None, expected=None, exit_code=0, stderr=b''):
        import base64
        raw = c.json_bytes(self.header) + DATA + c.json_bytes(self.footer) if payload is None else payload

        async def process(_):
            child = await asyncio.create_subprocess_exec(
                sys.executable, '-c', 'import sys,base64;sys.stdout.buffer.write(base64.b64decode(sys.argv[1]));sys.stderr.buffer.write(base64.b64decode(sys.argv[3]));sys.exit(int(sys.argv[2]))',
                base64.b64encode(raw).decode(), str(exit_code), base64.b64encode(stderr).decode(),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, start_new_session=True)
            # Tiny fixtures fit in the StreamReader buffer. Reap this finite
            # fixture producer before testing parser failures, so cleanup does
            # not depend on sandbox permission to kill an already-exiting PID.
            await child.wait()
            return child

        with patch.object(server, 'open_remote', side_effect=process):
            return await server.stream_one(self.obj, self.fd, 'out.json', expected)

    async def assert_transfer_error(self, retryable, **kwargs):
        with self.assertRaises(server.TransferError) as caught:
            await self.run_stream(**kwargs)
        self.assertEqual(caught.exception.retryable, retryable)
        self.assertFalse((self.root / 'out.json').exists())
        return caught.exception

    async def test_valid_stream(self):
        result = await self.run_stream(expected=DIGEST)
        self.assertTrue(result['expected_sha256_verified'])
        self.assertIn('throughput_bytes_per_second', result)
        self.assertEqual((self.root / 'out.json').read_bytes(), DATA)
        self.assertFalse((self.root / 'out.json.partial').exists())

    async def test_wrong_expected_sha_no_publish(self):
        await self.assert_transfer_error(False, expected='0' * 64)
        self.assertTrue((self.root / 'out.json.partial').exists())

    async def test_changed_metadata_no_publish(self):
        self.footer['after'] = observed(size=99)
        await self.assert_transfer_error(False)

    async def test_wrong_remote_sha_no_publish(self):
        self.footer['sha256'] = '0' * 64
        await self.assert_transfer_error(True)

    async def test_truncated_no_publish(self):
        error = await self.assert_transfer_error(False, payload=c.json_bytes(self.header) + DATA[:2])
        self.assertEqual(error.reason, 'stream ended early')

    async def test_truncated_by_ssh_failure_is_retryable(self):
        error = await self.assert_transfer_error(True, payload=c.json_bytes(self.header) + DATA[:2],
                                                 exit_code=255)
        self.assertEqual(error.reason, 'ssh transport failed')

    async def test_remote_transient_failure_is_retryable(self):
        error = await self.assert_transfer_error(True, payload=b'', exit_code=1,
                                                 stderr=b'Gfarm URI helper failed: TimeoutError\n')
        self.assertEqual(error.remote_error_type, 'TimeoutError')

    async def test_remote_changed_source_is_final(self):
        error = await self.assert_transfer_error(False, payload=b'', exit_code=1,
                                                 stderr=b'Gfarm URI helper failed: ValueError\n')
        self.assertEqual(error.remote_error_type, 'ValueError')

    async def test_extra_stream_bytes_no_publish(self):
        raw = c.json_bytes(self.header) + DATA + c.json_bytes(self.footer) + b'extra'
        await self.assert_transfer_error(False, payload=raw)

    async def test_nonzero_exit_no_publish(self):
        await self.assert_transfer_error(False, exit_code=1)

    async def test_stalled_stream_is_retryable(self):
        class Silent:  # header, then nothing: no EOF and no exit
            def __init__(self, data):
                self.stdout, self.stderr = asyncio.StreamReader(), asyncio.StreamReader()
                self.stdout.feed_data(data)
                self.stderr.feed_eof()
                self.returncode, self.pid = 0, -1  # stop_process must not signal anything

            async def wait(self):
                return self.returncode

        async def process(_):
            return Silent(c.json_bytes(self.header) + DATA[:3])

        with patch.object(server, 'open_remote', side_effect=process), patch.object(c, 'STALL_SECONDS', .05):
            with self.assertRaises(server.TransferError) as caught:
                await server.stream_one(self.obj, self.fd, 'out.json')
        self.assertEqual((caught.exception.reason, caught.exception.retryable), ('stream stalled', True))
        self.assertFalse((self.root / 'out.json').exists())

    async def test_existing_file_not_overwritten(self):
        (self.root / 'out.json').write_bytes(b'keep')
        with self.assertRaises(FileExistsError):
            await self.run_stream()
        self.assertEqual((self.root / 'out.json').read_bytes(), b'keep')

    async def test_symlink_not_overwritten(self):
        (self.root / 'target').write_bytes(b'keep')
        (self.root / 'out.json').symlink_to(self.root / 'target')
        with self.assertRaises(FileExistsError):
            await self.run_stream()
        self.assertEqual((self.root / 'target').read_bytes(), b'keep')

    async def test_byte_counter_sees_every_chunk(self):
        received = []
        token = server.BYTES_RECEIVED.set(received.append)
        try:
            await self.run_stream()
        finally:
            server.BYTES_RECEIVED.reset(token)
        self.assertEqual(sum(received), len(DATA))

    async def test_bounded_diagnostics(self):
        stream = asyncio.StreamReader()
        stream.feed_data(b'x' * 11)
        stream.feed_eof()
        with self.assertRaises(ValueError):
            await server.bounded_read(stream, 10)


if __name__ == '__main__':
    unittest.main()
