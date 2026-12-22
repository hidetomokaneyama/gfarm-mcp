"""Dependency-free synthetic tests: MCP registration is stubbed, never a server.

The existing test suite exercises core and fake subprocess transport behavior.
It is not an MCP protocol, SSH, or Gfarm integration test. Run in an owned,
non-world-writable directory because destination checks deliberately reject /tmp.
"""
import json
from pathlib import Path
import socket
import subprocess
import sys
import types
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

def deny(*a, **k):
    raise RuntimeError('Network/live subprocesses disabled in offline suite')

socket.create_connection = deny
socket.socket.connect = deny
socket.socket.connect_ex = deny
socket.socket.sendto = deny
# The tests use a local Python subprocess for framed fake streams. They never
# run ssh or Gfarm; deny all other subprocess executables with an audit hook.
def audit(event, args):
    if event == 'subprocess.Popen':
        executable = str(args[0])
        if Path(executable).resolve() != Path(sys.executable).resolve():
            raise RuntimeError('Only the local Python fake-stream process is permitted')
sys.addaudithook(audit)

class NoServer:
    def __init__(self, *a, **k):
        pass
    def tool(self, *a, **k):
        return lambda function: function
    def run(self, *a, **k):
        raise RuntimeError('Starting an MCP service is not an offline test')

for name in ['mcp', 'mcp.server', 'mcp.server.fastmcp']:
    sys.modules[name] = types.ModuleType(name)
sys.modules['mcp.server.fastmcp'].FastMCP = NoServer
sys.modules['mcp.server.fastmcp'].Context = type('Context', (), {})
import test_download
suite = unittest.defaultTestLoader.loadTestsFromModule(test_download)
result = unittest.TextTestRunner(verbosity=1).run(suite)
print(json.dumps({'tests_run': result.testsRun, 'failures': len(result.failures),
                  'errors': len(result.errors), 'MCP_SDK_registration_stubbed': True,
                  'Gfarm_or_SSH_calls': 0}))
raise SystemExit(0 if result.wasSuccessful() else 1)
