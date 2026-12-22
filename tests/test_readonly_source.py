"""Real source-MCP parser/core -> Adapter contract with fake Gfarm command outputs.

No SDK transport, Gfarm process, credential or actual research body is used.
"""
from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

from a3_catalog.scoped_inventory import collect_scoped_inventory_session
from hpci_mcp.core import CommandResult, Policy, PolicyError
from hpci_mcp.xml_metadata import PassportGfarmOps, parse_access_acl, parse_execution_passport

ROOT_ID = 'example_root'
ROOT_URI = 'gfarm:///example-data'
SCOPE = 'research/runs'
FILE = SCOPE + '/result.dat'
URI = ROOT_URI + '/' + FILE
XML = f'''<executionPassport schemaVersion="2.2-trial-20260826" runId="example-run" outputId="result.dat">
<software name="ExampleSolver" version="1"/>
<storage uri="{URI}" rootId="{ROOT_ID}" relativePath="{FILE}" inode="123" generation="4" sizeBytes="3" mtimeUtc="2020-01-01T00:00:00Z" checksumAlgorithm="sha256" checksum="{hashlib.sha256(b'abc').hexdigest()}"/>
<policy owner="example_user" group="example_group" mode="0640" requestedMode="0640" aclPresent="false"/>
<updatedAtEpochSeconds>1</updatedAtEpochSeconds>
</executionPassport>'''


def synthetic_stat(uri, *, generation=4, symlink=False):
    file = uri == URI
    kind = 'symbolic link' if symlink else 'regular file' if file else 'directory'
    return (f'File: {uri}\nSize: {3 if file else 0} Filetype: {kind}\n'
            'Mode: (0640) Uid: (example_user) Gid: ( example_group)\n'
            f'Inode: {123 if file else 100} Gen: {generation}\n'
            'Modify: 2020-01-01 00:00:00.000000000 +0000\n')


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.environment = patch.dict(os.environ, {'USER': 'example_user', 'SUDO_USER': '',
                                      'HPCI_MCP_GFARM_XML_BIN': '/opt/gfarm-example-xml/bin'})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.ops = PassportGfarmOps(Policy(roots={ROOT_ID: ROOT_URI},
            audit_log=str(Path(self.directory.name) / 'audit.jsonl')))
        self.calls = []
        self.ops._run = self.command

    def command(self, name, args, **options):
        self.calls.append((name, list(args)))
        if name == 'gfstat':
            value = synthetic_stat(args[-1])
        elif name == 'gfls':
            value = '-rw-r----- 1 example_user example_group 3 Jan 01 2020 result.dat\n'
        elif name == 'gffindxmlattr':
            value = URI + '\ta3.execution_passport\n'
        elif name == 'gfxattr':
            value = XML
        elif name == 'gfgetfacl':
            value = 'user::rw-\ngroup::r--\nother::---\n'
        else:
            raise AssertionError('Unexpected command in synthetic test: ' + name)
        return CommandResult(value, '', 0, False)

    def test_real_source_five_tool_contract_connects_to_adapter(self):
        ops = self.ops
        called_tools = []
        class Session:
            async def call_tool(self, name, arguments):
                called_tools.append(name)
                value = getattr(ops, name)(**arguments)
                return types.SimpleNamespace(isError=False, structuredContent={'result': value}, content=[])
        result = asyncio.run(collect_scoped_inventory_session(Session(), ROOT_ID, SCOPE))
        self.assertEqual(result['object_bindings'], 1)
        self.assertEqual(result['entries'][0]['path'], FILE)
        self.assertEqual(result['passports'][0]['software']['name'], 'ExampleSolver')
        self.assertEqual(result['passports'][0]['passport_digest'], hashlib.sha256(XML.encode()).hexdigest())
        self.assertEqual(set(called_tools), {'policy_info', 'inventory_page',
            'find_xml_passports', 'get_object_binding', 'get_xml_passport'})
        self.assertEqual(called_tools.count('policy_info'), 2)
        self.assertFalse(result['scoped_consistency']['storage_point_in_time_snapshot'])
        self.assertNotIn('gfexport', {name for name, _ in self.calls})

    def test_xml_rejects_dtd_entities_duplicate_or_wrong_root(self):
        for text in ('<!DOCTYPE executionPassport>' + XML,
                     '<!ENTITY example "x">' + XML,
                     XML.replace('</executionPassport>', '<software name="second"/></executionPassport>'),
                     '<wrong/>'):
            with self.subTest(text=text[:30]), self.assertRaises(PolicyError):
                parse_execution_passport(text, ROOT_ID, FILE)

    def test_xml_rejects_storage_identity_and_policy_mismatch(self):
        for before, after in ((f'rootId="{ROOT_ID}"', 'rootId="different"'),
                              ('requestedMode="0640"', 'requestedMode="0644"'),
                              ('checksumAlgorithm="sha256"', 'checksumAlgorithm="unknown"')):
            with self.subTest(field=before), self.assertRaises(PolicyError):
                parse_execution_passport(XML.replace(before, after), ROOT_ID, FILE)

    def test_fixed_harvester_predicate_is_exampleized_consistently(self):
        acl = 'user::rw-\nuser:example_harvester:r--\ngroup::r--\nmask::r--\nother::---\n'
        self.assertEqual(parse_access_acl(acl)['profile'], 'metadata-harvester-only-v1')
        self.assertEqual(parse_access_acl(acl.replace('example_harvester', 'different_user'))['profile'],
                         'extended-acl-unclassified')

    def test_unknown_command_and_path_escape_rejected(self):
        with self.assertRaises(PolicyError):
            self.ops._command('gfreg', ['anything'])
        for value in ('../escape', '/absolute', 'gfarm:///elsewhere'):
            with self.subTest(path=value), self.assertRaises(PolicyError):
                self.ops._resolve(ROOT_ID, value)

    def test_symlink_rejected_before_xml_read(self):
        self.ops._run = lambda name, args, **kwargs: CommandResult(synthetic_stat(args[-1], symlink=True), '', 0, False)
        with self.assertRaises(PolicyError):
            self.ops.get_xml_passport(ROOT_ID, FILE)

    def test_source_change_between_xml_observations_rejected(self):
        original = self.command
        xml_seen = False
        def changed(name, args, **kwargs):
            nonlocal xml_seen
            if name == 'gfxattr':
                xml_seen = True
            if name == 'gfstat' and args[-1] == URI and xml_seen:
                return CommandResult(synthetic_stat(URI, generation=5), '', 0, False)
            return original(name, args, **kwargs)
        self.ops._run = changed
        with self.assertRaises(PolicyError):
            self.ops.get_xml_passport(ROOT_ID, FILE)

    def test_source_mcp_facade_registers_required_tools(self):
        registered = []
        class FakeFastMCP:
            def __init__(self, *args, **kwargs):
                pass
            def tool(self):
                def add(function):
                    registered.append(function.__name__)
                    return function
                return add
        fake = types.ModuleType('mcp.server.fastmcp')
        fake.FastMCP = FakeFastMCP
        path = Path(__file__).parents[1] / 'src' / 'hpci_mcp' / 'server.py'
        spec = importlib.util.spec_from_file_location('_source_mcp_facade_test', path)
        module = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {'mcp': types.ModuleType('mcp'),
                        'mcp.server': types.ModuleType('mcp.server'), 'mcp.server.fastmcp': fake}), patch.dict(
                        os.environ, {'HPCI_MCP_ROOTS_JSON': '{"example_root":"gfarm:///example-data"}'}):
            spec.loader.exec_module(module)
        self.assertTrue({'policy_info', 'inventory_page', 'find_xml_passports',
            'get_object_binding', 'get_xml_passport', 'gfarm_health', 'gfarm_whoami'}.issubset(registered))
        self.assertEqual(len(registered), 17)


if __name__ == '__main__':
    unittest.main()
