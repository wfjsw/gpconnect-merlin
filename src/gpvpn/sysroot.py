"""Minimal glibc/gnutls runtime for the upstream (Ubuntu-built) gpclient/gpservice.

The router's own libc is far too old and /lib is a read-only squashfs, so the
upstream binaries are re-pointed (patchelf) at a private ~10 MB library
directory instead of using a chroot: no mounts, no namespaces, no extra
daemons, and the vpnc-script keeps running natively on the router.

Libraries come from Debian (xz-compressed .debs that stdlib can unpack), taken
from the newest of <suite>, <suite>-updates, <suite>-security.  Hashes are
taken from the Packages index fetched over HTTPS.
"""
import contextlib
import io
import lzma
import os
import tarfile

from . import paths, util
from .util import GpvpnError, log

MIRROR = "https://deb.debian.org/debian"
SECURITY_MIRROR = "https://deb.debian.org/debian-security"
DEFAULT_SUITE = "bookworm"      # glibc 2.36; upstream needs >= 2.34
ARCH_MAP = {"aarch64": "arm64", "armv7l": "armhf", "x86_64": "amd64"}
LOADER_NAMES = {"arm64": "ld-linux-aarch64.so.1", "armhf": "ld-linux-armhf.so.3",
                "amd64": "ld-linux-x86-64.so.2"}

# What gpclient/gpservice 3.x link against (ldd on the Ubuntu build). Extra
# packages can be added with `gpvpn sysroot add <pkg>` if a release needs more.
BASE_PACKAGES = [
    "libc6", "libgcc-s1", "zlib1g", "liblz4-1", "libgnutls30", "libp11-kit0",
    "libhogweed6", "libnettle8", "libgmp10", "libidn2-0", "libunistring2",
    "libtasn1-6", "libffi8",
]


def deb_arch():
    m = os.uname().machine
    if m not in ARCH_MAP:
        raise GpvpnError("unsupported CPU architecture: %s" % m)
    return ARCH_MAP[m]


def lib_dir(root=None):
    return os.path.join(root or paths.SYSROOT, "lib")


def loader_path(root=None):
    return os.path.join(lib_dir(root), LOADER_NAMES[deb_arch()])


def manifest():
    return util.read_json(os.path.join(paths.SYSROOT, "manifest.json"))


def installed():
    m = manifest()
    return bool(m) and os.path.exists(loader_path())


# --------------------------------------------------------------------- index
def _suites(suite):
    # later entries win: security > updates > main
    return [(MIRROR, suite), (MIRROR, suite + "-updates"), (SECURITY_MIRROR, suite + "-security")]


def _parse_packages_xz(url, wanted):
    """Stream a Packages.xz index, keep only wanted package stanzas."""
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": util.UA})
    found = {}
    dec = lzma.LZMADecompressor()
    buf = b""
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            while True:
                chunk = r.read(128 * 1024)
                if not chunk:
                    break
                try:
                    buf += dec.decompress(chunk)
                except EOFError:
                    break
                while b"\n\n" in buf:
                    stanza, buf = buf.split(b"\n\n", 1)
                    _take(stanza, wanted, found)
        if buf.strip():
            _take(buf, wanted, found)
    except OSError as e:
        raise GpvpnError("cannot read package index %s: %s" % (url, e)) from e
    return found


def _take(stanza, wanted, found):
    # cheap pre-filter before decoding the whole stanza
    first = stanza.lstrip(b"\n").split(b"\n", 1)[0]
    if not first.startswith(b"Package: "):
        return
    name = first[9:].decode().strip()
    if name not in wanted:
        return
    fields = {}
    for line in stanza.decode("utf-8", "replace").splitlines():
        if line[:1] in (" ", "\t") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        fields[k] = v.strip()
    if {"Version", "Filename", "SHA256"} <= fields.keys():
        found[name] = fields


def resolve(packages, suite):
    arch = deb_arch()
    wanted = set(packages)
    chosen = {}
    for base, name in _suites(suite):
        url = "%s/dists/%s/main/binary-%s/Packages.xz" % (base, name, arch)
        try:
            found = _parse_packages_xz(url, wanted)
        except GpvpnError:
            if name == suite:        # the base suite must exist; -updates/-security may be absent
                raise
            continue
        for pkg, f in found.items():
            f["_base"] = base
            chosen[pkg] = f
    missing = sorted(wanted - chosen.keys())
    if missing:
        raise GpvpnError("packages not found in %s/%s: %s" % (suite, arch, ", ".join(missing)))
    return chosen


# ----------------------------------------------------------------- unpacking
def _ar_member(path, prefix):
    with open(path, "rb") as f:
        if f.read(8) != b"!<arch>\n":
            raise GpvpnError("not an ar archive: %s" % path)
        while True:
            hdr = f.read(60)
            if len(hdr) < 60:
                break
            name = hdr[:16].decode("ascii", "replace").strip().rstrip("/")
            size = int(hdr[48:58])
            if name.startswith(prefix):
                return name, f.read(size)
            f.seek(size + (size & 1), 1)
    raise GpvpnError("member %s* not found in %s" % (prefix, path))


def _unpack_libs(deb, dest):
    """Copy shared objects from a .deb into flat dest/ (files, then symlinks)."""
    name, blob = _ar_member(deb, "data.tar")
    if name.endswith(".zst"):
        raise GpvpnError("zstd-compressed deb not supported (%s); use a Debian suite" % name)
    tf = tarfile.open(fileobj=io.BytesIO(blob), mode="r:*")
    links = []
    for m in tf.getmembers():
        parts = m.name.lstrip("./").split("/")
        # only files that sit directly in a lib dir, e.g. usr/lib/aarch64-linux-gnu/libc.so.6
        if "lib" not in parts[:2] or len(parts) > 4 or ".so" not in parts[-1]:
            continue
        if m.isreg():
            data = tf.extractfile(m).read()
            util.atomic_write(os.path.join(dest, parts[-1]), data, 0o755)
        elif m.issym():
            links.append((parts[-1], os.path.basename(m.linkname)))
    for name, target in links:
        p = os.path.join(dest, name)
        if os.path.lexists(p) or name == target:
            continue
        os.symlink(target, p)


def install(suite=DEFAULT_SUITE, extra=(), force=False):
    if installed() and not force:
        return manifest()
    prev_extra = (manifest() or {}).get("extra", [])
    pkgs = list(dict.fromkeys(list(BASE_PACKAGES) + list(prev_extra) + list(extra)))
    log("sysroot: resolving %d packages from debian %s", len(pkgs), suite)
    chosen = resolve(pkgs, suite)
    work = util.staging_dir("sysroot-")
    try:
        out = os.path.join(work, "lib")
        os.makedirs(out)
        meta = {}
        for pkg in pkgs:
            f = chosen[pkg]
            deb = os.path.join(work, pkg + ".deb")
            log("sysroot: fetching %s %s", pkg, f["Version"])
            util.download("%s/%s" % (f["_base"], f["Filename"]), deb, sha256=f["SHA256"])
            _unpack_libs(deb, out)
            os.unlink(deb)
            meta[pkg] = {"version": f["Version"], "sha256": f["SHA256"], "suite_base": f["_base"]}
        loader = os.path.join(out, LOADER_NAMES[deb_arch()])
        if not os.path.exists(loader):
            raise GpvpnError("dynamic loader %s missing from libc6 package" % LOADER_NAMES[deb_arch()])
        os.chmod(loader, 0o755)
        util.write_json(os.path.join(work, "manifest.json"),
                        {"suite": suite, "arch": deb_arch(), "built": util.now(), "packages": meta,
                         "extra": sorted(set(extra) | set(prev_extra))})
        # swap in atomically
        old = paths.SYSROOT + ".old"
        util.rmtree(old)
        if os.path.exists(paths.SYSROOT):
            os.rename(paths.SYSROOT, old)
        os.rename(work, paths.SYSROOT)
        work = None
        util.rmtree(old)
    finally:
        if work:
            util.rmtree(work)
    log("sysroot: installed (%s)", suite)
    return manifest()


# soname -> Debian package, for libraries a future upstream release may start using
SONAME_PKG = {
    "liblzma.so.5": "liblzma5", "libzstd.so.1": "libzstd1", "libbz2.so.1.0": "libbz2-1.0",
    "libstdc++.so.6": "libstdc++6", "libssl.so.3": "libssl3", "libcrypto.so.3": "libssl3",
    "libdbus-1.so.3": "libdbus-1-3", "libsystemd.so.0": "libsystemd0", "libcap.so.2": "libcap2",
    "libgcrypt.so.20": "libgcrypt20", "libgpg-error.so.0": "libgpg-error0",
    "libbrotlidec.so.1": "libbrotli1", "libbrotlienc.so.1": "libbrotli1",
    "libbrotlicommon.so.1": "libbrotli1", "libxml2.so.2": "libxml2", "libicuuc.so.72": "libicu72",
    "libicudata.so.72": "libicu72", "libicui18n.so.72": "libicu72", "libcom_err.so.2": "libcom-err2",
    "libkrb5.so.3": "libkrb5-3", "libk5crypto.so.3": "libk5crypto3", "libkrb5support.so.0": "libkrb5support0",
    "libgssapi_krb5.so.2": "libgssapi-krb5-2", "libkeyutils.so.1": "libkeyutils1",
    "libselinux.so.1": "libselinux1", "libpcre2-8.so.0": "libpcre2-8-0",
}


def needed(path):
    p = util.run([paths.PATCHELF, "--print-needed", path], check=True)
    return [ln.strip() for ln in p.stdout.splitlines() if ln.strip()]


def unresolved(binaries):
    """DT_NEEDED sonames (transitively, through sysroot libs) that the sysroot lacks."""
    lib = lib_dir()
    have = set(os.listdir(lib))
    seen, missing, todo = set(), set(), list(binaries)
    while todo:
        f = todo.pop()
        for so in needed(f):
            if so in seen:
                continue
            seen.add(so)
            if so in have:
                todo.append(os.path.join(lib, so))
            else:
                missing.add(so)
    return sorted(missing)


def ensure_for(binaries, rounds=4):
    """Make the sysroot satisfy `binaries`, pulling in known Debian packages if needed."""
    for _ in range(rounds):
        miss = unresolved(binaries)
        if not miss:
            return
        unknown = [m for m in miss if m not in SONAME_PKG]
        if unknown:
            raise GpvpnError("binary needs libraries I cannot map to a Debian package: %s\n"
                             "find the package and run: gpvpn sysroot add <package>" % ", ".join(unknown))
        extra = sorted({SONAME_PKG[m] for m in miss} | set((manifest() or {}).get("extra", [])))
        log("sysroot: release needs %s -> adding %s", ", ".join(miss), ", ".join(extra))
        install(extra=extra, force=True)
    raise GpvpnError("could not satisfy library dependencies: %s" % ", ".join(unresolved(binaries)))


def patch_binary(binary):
    """Point an upstream ELF at the sysroot loader + libs (in place)."""
    if not os.path.exists(paths.PATCHELF):
        ensure_patchelf()
    # --force-rpath => DT_RPATH, which (unlike DT_RUNPATH) also applies to the
    # dependencies of our libraries, so libgnutls finds libidn2 etc. in the sysroot.
    util.run([paths.PATCHELF, "--set-interpreter", loader_path(), "--force-rpath",
              "--set-rpath", lib_dir(), binary], check=True)


def ensure_patchelf():
    if os.path.exists(paths.PATCHELF):
        return
    log("installing patchelf through Entware opkg (about 200 KB)")
    util.run(["/opt/bin/opkg", "install", "patchelf"], timeout=300, check=True)
    if not os.path.exists(paths.PATCHELF):
        raise GpvpnError("patchelf still missing after opkg install")


def remove():
    util.rmtree(paths.SYSROOT)


def status():
    m = manifest()
    if not m:
        return {"installed": False}
    size = 0
    for fn in os.listdir(lib_dir()):
        with contextlib.suppress(OSError):
            size += os.path.getsize(os.path.join(lib_dir(), fn))
    return {"installed": installed(), "suite": m.get("suite"), "arch": m.get("arch"),
            "built": m.get("built"), "bytes": size,
            "packages": {k: v["version"] for k, v in m.get("packages", {}).items()}}
