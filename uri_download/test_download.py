"""Offline tests. Fake bytes/processes only; never call a Gfarm server."""
import asyncio
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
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

        self.inspector = AsyncMock(side_effect=inspect)
        self.streamer = AsyncMock(side_effect=stream)
        self.service = server.DownloadService(self.inspector, self.streamer, [str(self.root)])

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

    async def run_stream(self, payload=None, expected=None, exit_code=0):
        import base64
        raw = c.json_bytes(self.header) + DATA + c.json_bytes(self.footer) if payload is None else payload

        async def process(_):
            child = await asyncio.create_subprocess_exec(
                sys.executable, '-c', 'import sys,base64;sys.stdout.buffer.write(base64.b64decode(sys.argv[1]));sys.exit(int(sys.argv[2]))',
                base64.b64encode(raw).decode(), str(exit_code), stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE, start_new_session=True)
            # Tiny fixtures fit in the StreamReader buffer. Reap this finite
            # fixture producer before testing parser failures, so cleanup does
            # not depend on sandbox permission to kill an already-exiting PID.
            await child.wait()
            return child

        with patch.object(server, 'open_remote', side_effect=process):
            return await server.stream_one(self.obj, self.fd, 'out.json', expected)

    async def test_valid_stream(self):
        result = await self.run_stream(expected=DIGEST)
        self.assertTrue(result['expected_sha256_verified'])
        self.assertEqual((self.root / 'out.json').read_bytes(), DATA)
        self.assertFalse((self.root / 'out.json.partial').exists())

    async def test_wrong_expected_sha_no_publish(self):
        with self.assertRaises(ValueError):
            await self.run_stream(expected='0' * 64)
        self.assertFalse((self.root / 'out.json').exists())
        self.assertTrue((self.root / 'out.json.partial').exists())

    async def test_changed_metadata_no_publish(self):
        self.footer['after'] = observed(size=99)
        with self.assertRaises(ValueError):
            await self.run_stream()
        self.assertFalse((self.root / 'out.json').exists())

    async def test_wrong_remote_sha_no_publish(self):
        self.footer['sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            await self.run_stream()

    async def test_truncated_no_publish(self):
        with self.assertRaises(ValueError):
            await self.run_stream(payload=c.json_bytes(self.header) + DATA[:2])

    async def test_extra_stream_bytes_no_publish(self):
        raw = c.json_bytes(self.header) + DATA + c.json_bytes(self.footer) + b'extra'
        with self.assertRaises(ValueError):
            await self.run_stream(payload=raw)

    async def test_nonzero_exit_no_publish(self):
        with self.assertRaises(RuntimeError):
            await self.run_stream(exit_code=1)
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

    async def test_bounded_diagnostics(self):
        stream = asyncio.StreamReader()
        stream.feed_data(b'x' * 11)
        stream.feed_eof()
        with self.assertRaises(ValueError):
            await server.bounded_read(stream, 10)


if __name__ == '__main__':
    unittest.main()
