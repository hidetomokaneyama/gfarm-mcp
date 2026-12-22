"""Gfarm health and whoami with synthetic command output in the real formats.

The formats follow gfmdhost.c (do_list), gfdf.c (display_statfs_nodes, precise
format) and gfhost.c (callback_long_format). No Gfarm process is started.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from hpci_mcp.core import (CommandError, CommandResult, GfarmOps, Policy, PolicyError,
                           parse_gfdf, parse_gfhost_long, parse_gfmdhost)

ROOT_ID = 'example_root'
ROOT_URI = 'gfarm:///example-data'
GFMDHOST = ('+ master -     m west-fm      mds1.example.org 601\n'
            '+ slave  sync  c west-fm      mds2.example.org 601\n'
            '| slave  async c east-fm      mds3.example.org 601\n')
GFDF = ('    1K-blocks          Used         Avail Use% Host\n'
        '   1000000000     400000000     600000000  40% fs1.example.org\n'
        '   1000000000     999900000        100000 100% fs2.example.org\n'
        '   1000000000     100000000     900000000  10% fs3.example.org\n'
        '----------------------------------------------\n'
        '   3000000000    1500000000    1500100000  50% \n')
GFHOST = ('0.01/0.03/0.05 s x86_64 8 fs1.example.org 600 0(192.0.2.1)\n'
          '0.10/0.10/0.10 s x86_64 8 fs2.example.org 600 0\n'
          '-.--/-.--/-.-- - x86_64 8 fs3.example.org 600 1\n'
          'x.xx/x.xx/x.xx - x86_64 8 fs4.example.org 600 0\n'
          '0.20/0.20/0.20 x x86_64 8 fs5.example.org 600 0 [fs5-ib.example.org(192.0.2.5)]\n')
GFHOST_STDERR = ('fs3.example.org: connection refused\n'
                 'fs4.example.org: no route to host\n'
                 'fs5.example.org: TLS runtime error\n')


class HealthTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.audit = Path(directory.name) / 'audit.jsonl'
        environment = patch.dict(os.environ, {'USER': 'example_user', 'SUDO_USER': ''})
        environment.start()
        self.addCleanup(environment.stop)
        self.ops = GfarmOps(Policy(roots={ROOT_ID: ROOT_URI}, audit_log=str(self.audit)))
        self.outputs = {'gfwhoami': 'example_gfarm_user\n', 'gfmdhost': GFMDHOST,
                        'gfdf': GFDF, 'gfhost': GFHOST}
        self.failures, self.calls = {}, []
        self.ops._run = self.command

    def command(self, name, args, **options):
        self.calls.append((name, list(args), options.get('check', True)))
        if name in self.failures:
            raise CommandError(f'{name} failed (1): {self.failures[name]}')
        stderr = GFHOST_STDERR if name == 'gfhost' else ''
        return CommandResult(stdout=self.outputs[name], stderr=stderr, returncode=0, truncated=False)

    def test_parsers_follow_gfarm_formats(self):
        servers = parse_gfmdhost(GFMDHOST)
        self.assertEqual([(s['state'], s['role'], s['replication'], s['kind']) for s in servers],
                         [('ok', 'master', None, 'default_master'), ('ok', 'slave', 'sync', 'master_candidate'),
                          ('behind', 'slave', 'async', 'master_candidate')])
        hosts, total = parse_gfdf(GFDF)
        self.assertEqual([h['host'] for h in hosts], ['fs1.example.org', 'fs2.example.org', 'fs3.example.org'])
        self.assertEqual(total, {'blocks_kib': 3000000000, 'used_kib': 1500000000, 'avail_kib': 1500100000})
        rows = parse_gfhost_long(GFHOST)
        self.assertEqual([(r['state'], r['read_only']) for r in rows],
                         [('up', False), ('up', False), ('gfsd_refused', True), ('unreachable', False),
                          ('connection_failed', False)])
        self.assertNotIn('192.0.2', json.dumps(rows))

    def test_healthy_gfarm(self):
        result = self.ops.gfarm_health()
        self.assertTrue(result['ok'])
        self.assertEqual(result['failed_checks'], [])
        self.assertEqual(result['gfarm_user'], 'example_gfarm_user')
        self.assertEqual(result['metadata']['master'], 'mds1.example.org')
        self.assertEqual(result['metadata']['not_ok_count'], 1)
        self.assertEqual(result['file_servers']['accessible_count'], 2)
        self.assertEqual([(p['state'], p['reason']) for p in result['file_servers']['not_accessible']],
                         [('gfsd_refused', 'connection refused'), ('unreachable', 'no route to host'),
                          ('connection_failed', 'TLS runtime error')])
        self.assertEqual(result['capacity']['writable_file_server_count'], 1)  # fs2 is below 512 MiB
        self.assertEqual(result['capacity']['writable_avail_bytes'], 600000000 * 1024)
        self.assertNotIn('192.0.2', json.dumps(result))
        self.assertIn(('gfhost', ['-lvu'], False), self.calls)
        self.assertIn(('gfmdhost', ['-l'], True), self.calls)

    def test_each_failed_check_is_reported(self):
        cases = (
            ({'gfmdhost': GFMDHOST.replace('+ master', '| master')}, {}, ['metadata']),
            ({}, {'gfmdhost': 'cannot connect to metadata server'}, ['metadata']),
            ({'gfhost': GFHOST.replace('0.01/0.03/0.05 s', 'x.xx/x.xx/x.xx -')
                              .replace('0.10/0.10/0.10 s', '-.--/-.--/-.-- -')}, {}, ['capacity', 'file_servers']),
            ({'gfhost': GFHOST.replace('fs1.example.org 600 0', 'fs1.example.org 600 1')}, {}, ['capacity']),
            ({}, {'gfdf': 'no filesystem node'}, ['capacity']),
        )
        for outputs, failures, expected in cases:
            with self.subTest(expected=expected, failures=failures):
                self.outputs.update(outputs)
                self.failures = failures
                result = self.ops.gfarm_health()
                self.assertFalse(result['ok'])
                self.assertEqual(result['failed_checks'], expected)
                self.setUp()

    def test_free_space_threshold(self):
        self.assertEqual(self.ops.gfarm_health(min_free_bytes=0)['capacity']['writable_file_server_count'], 2)
        self.assertFalse(self.ops.gfarm_health(min_free_bytes=10**15)['ok'])
        for value in (-1, 1.5, True, '1'):
            with self.subTest(value=value), self.assertRaises(PolicyError):
                self.ops.gfarm_health(min_free_bytes=value)

    def test_whoami_and_root_selection(self):
        self.assertEqual(self.ops.gfarm_whoami()['gfarm_user'], 'example_gfarm_user')
        self.assertEqual(self.ops.gfarm_whoami(ROOT_ID)['root_id'], ROOT_ID)
        self.assertIn(('gfwhoami', ['-P', ROOT_URI], True), self.calls)
        self.calls.clear()
        self.ops.gfarm_health(ROOT_ID)
        self.assertTrue(all(args[-2:] == ['-P', ROOT_URI] for _, args, _ in self.calls))
        with self.assertRaises(PolicyError):
            self.ops.gfarm_whoami('unknown_root')
        self.outputs['gfwhoami'] = 'two words\n'
        with self.assertRaises(CommandError):
            self.ops.gfarm_whoami()

    def test_identity_failure_does_not_hide_other_checks(self):
        self.failures = {'gfwhoami': 'authentication error'}
        result = self.ops.gfarm_health()
        self.assertTrue(result['ok'])
        self.assertIsNone(result['gfarm_user'])
        self.assertIn('authentication error', result['gfarm_user_error'])

    def test_audit_records_tool_without_user_name(self):
        self.ops.gfarm_whoami()
        self.ops.gfarm_health()
        records = [json.loads(line) for line in self.audit.read_text().splitlines()]
        self.assertEqual([r['tool'] for r in records], ['gfarm_whoami', 'gfarm_health'])
        self.assertTrue(all(r['success'] for r in records))
        self.assertNotIn('example_gfarm_user', self.audit.read_text())
        self.assertEqual(self.ops.policy_info()['health_tools'], ['gfarm_health', 'gfarm_whoami'])
