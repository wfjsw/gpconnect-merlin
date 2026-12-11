"""Install / switch / remove upstream GlobalProtect-openconnect releases.

Layout (all on the USB disk):
  DATA/versions/<ver>/bin/{gpclient,gpservice}   patched to use DATA/sysroot
  DATA/versions/<ver>/meta.json                  hash, caps, install time
  DATA/current -> versions/<ver>                 what `connect` runs
Only gpclient + gpservice are kept; gpauth/gpgui pull in WebKitGTK and are
never needed here (SAML is completed in *your* browser, see session.py).
"""
import contextlib
import os
import re
import tarfile
import time

from . import paths, sysroot, util
from .util import GpvpnError, log

REPO = "yuezk/GlobalProtect-openconnect"
API = "https://api.github.com/repos/%s/releases?per_page=30" % REPO
DL = "https://github.com/%s/releases/download/" % REPO
KEEP = ("gpclient", "gpservice")
CACHE_TTL = 6 * 3600
ASSET_ARCH = {"aarch64": "aarch64", "x86_64": "x86_64"}


def _asset_arch():
    m = os.uname().machine
    if m not in ASSET_ARCH:
        raise GpvpnError("no upstream binary builds for CPU %s" % m)
    return ASSET_ARCH[m]


def _norm(spec):
    if spec is not None and not isinstance(spec, str):
        raise GpvpnError("bad version %r" % (spec,))
    spec = (spec or "").strip()
    return spec[1:] if spec[:1] in ("v", "V") else spec


def _valid_version(v):
    return bool(re.fullmatch(r"[0-9]+(\.[0-9]+){1,3}([-.][0-9A-Za-z.]+)?", v))


def _asset(ver):
    return "globalprotect-openconnect_%s_%s.bin.tar.xz" % (ver, _asset_arch())


# ------------------------------------------------------------------- remote
def remote(force=False):
    """Releases that ship a binary tarball for this CPU, newest first."""
    cache = os.path.join(paths.CACHE, "releases.json")
    c = util.read_json(cache)
    if c and not force and util.now() - c.get("ts", 0) < CACHE_TTL:
        return c["releases"]
    import json
    data = json.loads(util.http_get(API, headers={"Accept": "application/vnd.github+json"}).decode())
    out = []
    want = _asset_arch()
    for r in data:
        ver = _norm(r.get("tag_name", ""))
        names = {a["name"] for a in r.get("assets", [])}
        if _asset(ver) in names and _valid_version(ver):
            out.append({"version": ver, "published": r.get("published_at", ""),
                        "prerelease": bool(r.get("prerelease")), "arch": want})
    util.ensure_dir(paths.CACHE)
    util.write_json(cache, {"ts": util.now(), "releases": out})
    return out


def latest(include_prerelease=False):
    for r in remote():
        if include_prerelease or not r["prerelease"]:
            return r["version"]
    raise GpvpnError("no installable release found")


# -------------------------------------------------------------------- local
def current_version():
    try:
        return os.path.basename(os.readlink(paths.CURRENT))
    except OSError:
        return None


def list_installed():
    out = []
    cur = current_version()
    with contextlib.suppress(OSError):
        for v in sorted(os.listdir(paths.VERSIONS)):
            meta = util.read_json(os.path.join(paths.VERSIONS, v, "meta.json"))
            if meta:
                out.append({"version": v, "current": v == cur, **meta})
    return out


def binary(name):
    p = os.path.join(paths.CURRENT, "bin", name)
    if not os.path.exists(p):
        raise GpvpnError("no gpclient installed - run: gpvpn version install latest")
    return p


def caps_of(gpclient):
    """Feature-detect flags from --help so older/newer releases degrade clearly."""
    flags = set()
    for sub in ([], ["connect"]):
        p = util.run([gpclient] + sub + ["--help"], timeout=30)
        flags |= set(re.findall(r"--[a-z][a-z0-9-]+", p.stdout))
    return sorted(flags)


REQUIRED_CAPS = ("--browser", "--script", "--cookie-on-stdin")


def install(spec="latest", make_current=True, keep=2):
    ver = latest() if _norm(spec) in ("", "latest") else _norm(spec)
    if not _valid_version(ver):
        raise GpvpnError("bad version: %r" % spec)
    with util.flock(os.path.join(paths.RUN, "version.lock")):
        dest = os.path.join(paths.VERSIONS, ver)
        if os.path.exists(os.path.join(dest, "meta.json")):
            log("version %s already installed", ver)
            if make_current:
                use(ver)
            return ver
        sysroot.install()                      # no-op when present
        sysroot.ensure_patchelf()
        work = util.staging_dir("inst-")
        try:
            name = _asset(ver)
            tar = os.path.join(work, name)
            log("downloading %s", name)
            want = util.http_get(DL + "v%s/%s.sha256" % (ver, name)).decode().split()[0]
            digest = util.download(DL + "v%s/%s" % (ver, name), tar, sha256=want, timeout=120)
            stage = os.path.join(work, "bin")
            os.makedirs(stage)
            found = set()
            with tarfile.open(tar, "r:xz") as tf:
                for m in tf:
                    base = os.path.basename(m.name)
                    if m.isreg() and base in KEEP and m.name.endswith("usr/bin/" + base):
                        with tf.extractfile(m) as src, open(os.path.join(stage, base), "wb") as dst:
                            while True:
                                b = src.read(1 << 20)
                                if not b:
                                    break
                                dst.write(b)
                        os.chmod(os.path.join(stage, base), 0o755)
                        found.add(base)
            os.unlink(tar)
            if found != set(KEEP):
                raise GpvpnError("tarball is missing %s" % ", ".join(sorted(set(KEEP) - found)))
            bins = [os.path.join(stage, b) for b in KEEP]
            sysroot.ensure_for(bins)              # may pull extra Debian libs for new releases
            for b in bins:
                sysroot.patch_binary(b)
            for b in bins:                        # prove it by running both, not by inspection
                p = util.run([b, "--version"], timeout=30)
                if p.returncode != 0 or ver not in p.stdout:
                    raise GpvpnError("patched %s does not run: %s"
                                     % (os.path.basename(b), p.stdout.strip()[:800]))
            gp = os.path.join(stage, "gpclient")
            caps = caps_of(gp)
            lacking = [c for c in REQUIRED_CAPS if c not in caps]
            if lacking:
                raise GpvpnError("release %s lacks required options %s (too old for this manager)"
                                 % (ver, ", ".join(lacking)))
            util.ensure_dir(paths.VERSIONS)
            vdir = os.path.join(work, "v")
            os.makedirs(vdir)
            os.rename(stage, os.path.join(vdir, "bin"))
            util.write_json(os.path.join(vdir, "meta.json"),
                            {"installed": util.now(), "sha256": digest, "asset": name,
                             "caps": caps, "sysroot": (sysroot.manifest() or {}).get("suite")})
            os.rename(vdir, dest)
        finally:
            util.rmtree(work)
        log("installed %s", ver)
        if make_current:
            use(ver)
        prune(keep)
        return ver


def use(ver):
    ver = _norm(ver)
    if not _valid_version(ver):
        raise GpvpnError("bad version %r" % ver)
    if not os.path.exists(os.path.join(paths.VERSIONS, ver, "meta.json")):
        raise GpvpnError("version %s is not installed" % ver)
    tmp = paths.CURRENT + ".new"
    with contextlib.suppress(OSError):
        os.unlink(tmp)
    os.symlink(os.path.join("versions", ver), tmp)
    os.replace(tmp, paths.CURRENT)
    log("current version -> %s", ver)


def remove(ver):
    ver = _norm(ver)
    if not _valid_version(ver):
        raise GpvpnError("bad version %r" % ver)
    if ver == current_version():
        raise GpvpnError("%s is the active version; switch first with: gpvpn version use <other>" % ver)
    d = os.path.join(paths.VERSIONS, ver)
    if not os.path.isdir(d) or os.path.dirname(os.path.realpath(d)) != os.path.realpath(paths.VERSIONS):
        raise GpvpnError("version %s is not installed" % ver)
    util.rmtree(d)


def prune(keep):
    """Keep the active version plus the (keep-1) most recently installed others."""
    cur = current_version()
    others = sorted((v for v in list_installed() if v["version"] != cur),
                    key=lambda v: v.get("installed", 0), reverse=True)
    for v in others[max(0, keep - 1):]:
        log("pruning old version %s", v["version"])
        util.rmtree(os.path.join(paths.VERSIONS, v["version"]))


def check():
    """Compare installed vs newest stable. Used by the web page (cached 6h)."""
    cur = current_version()
    try:
        new = latest()
        err = None
    except GpvpnError as e:
        new, err = None, str(e)
    return {"current": cur, "latest": new, "update": bool(new and cur and new != cur
            and _vkey(new) > _vkey(cur)), "error": err, "checked": util.now()}


def _vkey(v):
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", v))
