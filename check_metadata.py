"""Offline integration of the bundled source-reader and search unit tests."""
from pathlib import Path
import socket
import sys
import unittest


def reject(*args, **kwargs):
    raise RuntimeError("No network or external programs in metadata tests")


def audit(event, args):
    if event in {"subprocess.Popen", "os.system", "os.posix_spawn"}:
        reject()


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(root / "src"))
    sys.addaudithook(audit)
    socket.create_connection = reject
    socket.socket.connect = reject
    socket.socket.connect_ex = reject
    socket.socket.sendto = reject
    suite = unittest.defaultTestLoader.discover(str(root / "tests"))
    if suite.countTestCases() != 17:
        raise SystemExit("Expected eight source-reader, two search and seven health tests")
    outcome = unittest.TextTestRunner().run(suite)
    raise SystemExit(0 if outcome.wasSuccessful() else 1)
