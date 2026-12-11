"""Small stdlib-only helpers shared by every module."""
import contextlib
import errno
import fcntl
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

from . import paths

UA = "gpvpn/0.1 (+asuswrt-merlin)"
_LOG_MAX = 192 * 1024


class GpvpnError(Exception):
    """User-facing error: message is shown as-is, no traceback."""


def ensure_dir(path, mode=0o755):
    os.makedirs(path, mode=mode, exist_ok=True)
    return path


def now():
    return int(time.time())


def log(msg, *args):
    """Append to the volatile log (size-capped) and mirror to stderr."""
    if args:
        msg = msg % args
    line = "%s %s\n" % (time.strftime("%H:%M:%S"), msg)
    try:
        ensure_dir(paths.RUN)
        with contextlib.suppress(OSError):
            if os.path.getsize(paths.LOG) > _LOG_MAX:
                os.replace(paths.LOG, paths.LOG + ".1")
        with open(paths.LOG, "a") as f:
            f.write(line)
    except OSError:
        pass
    sys.stderr.write(line)


def atomic_write(path, data, mode=0o644):
    """Write via temp file + rename so readers never see a partial file."""
    if isinstance(data, str):
        data = data.encode()
    d = os.path.dirname(path) or "."
    ensure_dir(d)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, obj, mode=0o644):
    atomic_write(path, json.dumps(obj, indent=1, sort_keys=True) + "\n", mode)


def run(cmd, timeout=60, check=False, env=None, input=None):
    """Run a command, capture text output. Never raises on non-zero unless check."""
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, env=env, input=input,
                           universal_newlines=True)
    except subprocess.TimeoutExpired as e:
        raise GpvpnError("command timed out after %ss: %s" % (timeout, " ".join(cmd))) from e
    except FileNotFoundError as e:
        raise GpvpnError("command not found: %s" % cmd[0]) from e
    if check and p.returncode != 0:
        raise GpvpnError("command failed (%d): %s\n%s" % (p.returncode, " ".join(cmd), p.stdout.strip()))
    return p


@contextlib.contextmanager
def flock(path, blocking=True):
    """Advisory lock on a file. Yields True if acquired, False if non-blocking busy."""
    ensure_dir(os.path.dirname(path))
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o644)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
        except OSError as e:
            if e.errno in (errno.EAGAIN, errno.EACCES) and not blocking:
                yield False
                return
            raise
        yield True
    finally:
        os.close(fd)  # closing releases the lock


def pid_alive(pid):
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError as e:
        return e.errno == errno.EPERM
    # zombies still answer kill(0); check /proc state
    try:
        with open("/proc/%d/stat" % pid) as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except (OSError, IndexError):
        return True


def read_pid(path):
    try:
        with open(path) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return 0


def http_get(url, timeout=30, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        raise GpvpnError("HTTP %d fetching %s" % (e.code, url)) from e
    except (urllib.error.URLError, OSError) as e:
        raise GpvpnError("cannot fetch %s: %s" % (url, e)) from e


def download(url, dest, sha256=None, timeout=60, max_bytes=200 * 1024 * 1024):
    """Stream url -> dest (a file on disk, not tmpfs), verifying sha256 if given."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    h = hashlib.sha256()
    n = 0
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r, open(dest, "wb") as f:
            while True:
                chunk = r.read(256 * 1024)
                if not chunk:
                    break
                n += len(chunk)
                if n > max_bytes:
                    raise GpvpnError("download too large: %s" % url)
                h.update(chunk)
                f.write(chunk)
    except urllib.error.HTTPError as e:
        raise GpvpnError("HTTP %d downloading %s" % (e.code, url)) from e
    except (urllib.error.URLError, OSError) as e:
        raise GpvpnError("cannot download %s: %s" % (url, e)) from e
    digest = h.hexdigest()
    if sha256 and digest != sha256.lower():
        with contextlib.suppress(OSError):
            os.unlink(dest)
        raise GpvpnError("sha256 mismatch for %s: got %s want %s" % (url, digest, sha256))
    return digest


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rmtree(path):
    import shutil
    shutil.rmtree(path, ignore_errors=True)


def staging_dir(prefix):
    """A scratch dir on the USB disk (never /tmp, which is RAM here)."""
    ensure_dir(paths.STAGING)
    return tempfile.mkdtemp(prefix=prefix, dir=paths.STAGING)
