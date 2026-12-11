"""Make the package importable on a dev PC (no fcntl) and keep tests off real paths."""
import os
import sys
import tempfile
import types

if "fcntl" not in sys.modules:
    try:
        import fcntl  # noqa
    except ImportError:
        sys.modules["fcntl"] = types.ModuleType("fcntl")
_root = tempfile.mkdtemp(prefix="gpvpn-test-")
for k, d in (("CODE", "code"), ("DATA", "data"), ("RUN", "run"), ("WWW", "www")):
    os.environ.setdefault("GPVPN_" + k, os.path.join(_root, d))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
