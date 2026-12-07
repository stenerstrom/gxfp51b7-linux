#!/usr/bin/env python3
"""Per-kernel transport modules for the active original Engine release.

The release's own modules serve the kernel it was built on. For every other
installed kernel, `--sync` (run by a pacman hook after kernel transactions)
compiles the release's reviewed kernel sources against that kernel's headers
into a root-owned store. The runtime accepts a stored module only when its
store entry binds it to the same source hashes as the active release manifest.
Compile-time layout assertions and the running-kernel BTF check still gate
every use. A missing or failed build only disables the fingerprint transport
on that kernel; password authentication is unaffected.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

PROJECT = Path(__file__).resolve().parents[1]
MANIFEST = 'native-sgx/engine-service-build/build.json'
STORE = Path('/opt/gxfp51b7/kernels')
CURRENT = Path('/opt/gxfp51b7/current')
MODULES_ROOT = Path('/usr/lib/modules')
MODULES = {
    'gxfp51b7_engine_service': 'native-probe/engine-service/gxfp51b7_engine_service.ko',
    'gxfp51b7_sealed': 'native-probe/gxfp51b7_sealed.ko',
}
KERNEL = re.compile(r'[0-9A-Za-z][0-9A-Za-z._+-]{0,63}')
SHA256 = re.compile('[0-9a-f]{64}')
# Kbuild input for the BIOS reader; the release ships only the engine Makefile.
SEALED_KBUILD = b'obj-m += gxfp51b7_sealed.o\n'


def emit(event, **fields):
    print(json.dumps(dict(event=event, **fields), separators=(',', ':')), flush=True)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def protected_directory(path, owner=0):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
        raise RuntimeError('Unprotected kernel module directory: ' + str(path))


def read_protected(path, owner=0, maximum=16 * 1024 * 1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_size > maximum or
                info.st_uid != owner or info.st_mode & 0o022):
            raise RuntimeError('Unprotected kernel module input: ' + str(path))
        data = source.read(maximum + 1)
        if len(data) != info.st_size:
            raise RuntimeError('Kernel module input changed while reading')
        return data


def kernel_sources(files):
    """The reviewed kernel-side sources, as bound by the release manifest."""
    return {name: digest for name, digest in files.items()
            if name.startswith('native-probe/') and
            not PurePosixPath(name).name.startswith('test_') and
            (name.endswith(('.c', '.h')) or PurePosixPath(name).name == 'Makefile')}


def release_manifest(project):
    manifest = json.loads((project / MANIFEST).read_text())
    if (manifest.get('schema') != 1 or manifest.get('probe') != 'original-engine-service' or
            type(manifest.get('checked_files')) is not dict or
            not isinstance(manifest.get('kernel'), str)):
        raise RuntimeError('Unexpected original Engine release manifest')
    return manifest


def stored_entry(manifest, kernel, store=STORE, owner=0):
    """Return the verified store record for kernel, or raise."""
    if not KERNEL.fullmatch(kernel):
        raise RuntimeError('Unexpected kernel release name')
    entry = store / kernel
    protected_directory(store, owner)
    protected_directory(entry, owner)
    record = json.loads(read_protected(entry / 'build.json', owner, maximum=1024 * 1024))
    if type(record) is not dict:
        raise RuntimeError('Unexpected stored kernel module record')
    modules = record.get('modules')
    if (record.get('schema') != 1 or record.get('kernel') != kernel or
            record.get('sources') != kernel_sources(manifest['checked_files']) or
            type(modules) is not dict or set(modules) != set(MODULES) or
            any(type(digest) is not str or not SHA256.fullmatch(digest) for digest in modules.values())):
        raise RuntimeError('Stored kernel modules do not match the active release')
    for name, digest in modules.items():
        if sha256(read_protected(entry / (name + '.ko'), owner)) != digest:
            raise RuntimeError('Stored kernel module changed: ' + name)
    return entry, record


def select_module(project, name, store=STORE, owner=0, kernel=None):
    """Return (path, sha256) of the module for the running kernel."""
    kernel = kernel or os.uname().release
    manifest = release_manifest(project)
    if manifest['kernel'] == kernel:
        relative = MODULES[name]
        expected = manifest['checked_files'].get(relative, '')
        if type(expected) is not str or not SHA256.fullmatch(expected):
            raise RuntimeError('Missing release transport identity')
        return project / relative, expected
    try:
        entry, record = stored_entry(manifest, kernel, store, owner)
    except (OSError, ValueError, RuntimeError) as error:
        raise RuntimeError('No fingerprint transport module for kernel ' + kernel) from error
    return entry / (name + '.ko'), record['modules'][name]


def installed_kernels(modules_root=MODULES_ROOT):
    """Kernels with an image installed; headers are checked separately."""
    if not modules_root.is_dir():
        return []
    return sorted(path.name for path in modules_root.iterdir()
                  if KERNEL.fullmatch(path.name) and (path / 'vmlinuz').is_file())


def build_modules(project, manifest, kernel, store=STORE, modules_root=MODULES_ROOT, run=subprocess.run):
    """Compile the release's kernel sources for kernel; return {name: bytes}.

    The work directory lives inside the protected store, never under TMPDIR,
    so an unprivileged user cannot swap the tree between build and hashing.
    """
    headers = modules_root / kernel / 'build'
    if not (headers / 'Makefile').is_file():
        raise RuntimeError('Kernel headers are not installed for ' + kernel)
    sources = kernel_sources(manifest['checked_files'])
    with tempfile.TemporaryDirectory(prefix='.kbuild-', dir=store) as temporary:
        work = Path(temporary)
        for relative, expected in sources.items():
            data = (project / relative).read_bytes()
            if sha256(data) != expected:
                raise RuntimeError('Release kernel source changed: ' + relative)
            target = work / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        (work / 'native-probe/Kbuild').write_bytes(SEALED_KBUILD)
        env = {'PATH': '/usr/bin', 'LANG': 'C', 'LC_ALL': 'C'}
        built = {}
        for name, relative in MODULES.items():
            directory = work / PurePosixPath(relative).parent
            result = run(['/usr/bin/make', '-C', str(headers), 'M=' + str(directory), 'W=1',
                          '-j' + str(os.cpu_count() or 1), 'modules'],
                         env=env, capture_output=True, text=True, timeout=900)
            if result.returncode:
                tail = (result.stdout + result.stderr)[-4000:]
                raise RuntimeError('Kernel module build failed for ' + kernel + ':\n' + tail)
            module = directory / (name + '.ko')
            vermagic = run(['/usr/bin/modinfo', '-F', 'vermagic', str(module)],
                           env=env, capture_output=True, text=True, timeout=30)
            if vermagic.returncode or not vermagic.stdout.startswith(kernel + ' '):
                raise RuntimeError('Built module does not target ' + kernel)
            built[name] = module.read_bytes()
        return built


def write_entry(store, kernel, record, modules, owner=0):
    store.mkdir(mode=0o755, exist_ok=True)
    protected_directory(store, owner)
    stage = Path(tempfile.mkdtemp(prefix='.stage-', dir=store))
    try:
        stage.chmod(0o755)
        for name, data in modules.items():
            path = stage / (name + '.ko')
            path.write_bytes(data)
            path.chmod(0o644)
        path = stage / 'build.json'
        path.write_text(json.dumps(record, indent=2, sort_keys=True) + '\n')
        path.chmod(0o644)
        os.sync()
        entry = store / kernel
        if entry.exists() or entry.is_symlink():
            retired = store / ('.old-' + kernel + '-' + str(os.getpid()))
            os.rename(entry, retired)
            os.rename(stage, entry)
            shutil.rmtree(retired)
        else:
            os.rename(stage, entry)
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def sync(project, store=STORE, modules_root=MODULES_ROOT, owner=0, run=subprocess.run,
         running=None):
    """Build missing modules for installed kernels and prune removed ones.

    Returns the list of kernels that still lack a usable transport module.
    """
    running = running or os.uname().release
    manifest = release_manifest(project)
    store.mkdir(mode=0o755, exist_ok=True)
    protected_directory(store, owner)
    with open(store / '.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for leftover in store.iterdir():
            if leftover.name.startswith(('.kbuild-', '.stage-', '.old-')) and not leftover.is_symlink():
                shutil.rmtree(leftover)
        kernels = installed_kernels(modules_root)
        missing = []
        for kernel in kernels:
            if kernel == manifest['kernel']:
                continue
            try:
                stored_entry(manifest, kernel, store, owner)
                emit('kernel_modules_current', kernel=kernel)
                continue
            except (OSError, ValueError, RuntimeError, AttributeError):
                pass
            try:
                modules = build_modules(project, manifest, kernel, store, modules_root, run)
                record = dict(schema=1, kernel=kernel, release=project.resolve().name,
                              built_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                              sources=kernel_sources(manifest['checked_files']),
                              modules={name: sha256(data) for name, data in modules.items()})
                write_entry(store, kernel, record, modules, owner)
                stored_entry(manifest, kernel, store, owner)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                emit('kernel_modules_failed', kernel=kernel, error=str(error)[-2000:])
                missing.append(kernel)
                continue
            emit('kernel_modules_built', kernel=kernel)
        keep = set(kernels) | {running}
        for entry in store.iterdir():
            if entry.name.startswith('.') or entry.name in keep:
                continue
            if entry.is_dir() and not entry.is_symlink():
                shutil.rmtree(entry)
                emit('kernel_modules_pruned', kernel=entry.name)
        return missing


def check(project, store=STORE, modules_root=MODULES_ROOT, owner=0, running=None):
    """Return problems: kernels (installed or running) without a usable module."""
    running = running or os.uname().release
    manifest = release_manifest(project)
    problems = []
    for kernel in sorted(set(installed_kernels(modules_root)) | {running}):
        if kernel == manifest['kernel']:
            continue
        try:
            stored_entry(manifest, kernel, store, owner)
        except (OSError, ValueError, RuntimeError):
            problems.append('No fingerprint transport module for kernel ' + kernel)
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--sync', action='store_true', help='build for installed kernels (root)')
    action.add_argument('--check', action='store_true', help='report kernels without a module')
    args = parser.parse_args()
    project = CURRENT.resolve(strict=True)
    if project.parent != Path('/opt/gxfp51b7/releases') or not re.fullmatch('[0-9a-f]{16}', project.name):
        raise SystemExit('No active protected original Engine release')
    if args.check:
        problems = check(project)
        for problem in problems:
            print('GXFP51B7: ' + problem, file=sys.stderr)
        return 1 if problems else 0
    if os.geteuid() != 0:
        raise SystemExit('Building the protected kernel module store requires root')
    os.umask(0o022)
    missing = sync(project)
    if missing:
        print('GXFP51B7 WARNING: fingerprint login is unavailable on kernel(s) ' + ', '.join(missing) +
              '; password login still works. See the log above.', file=sys.stderr)
    # A pacman hook must never fail the transaction for this.
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
