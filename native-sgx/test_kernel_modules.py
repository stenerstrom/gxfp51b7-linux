#!/usr/bin/env python3
"""Synthetic tests for per-kernel transport module selection and builds."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import kernel_modules
from kernel_modules import MANIFEST, MODULES, check, select_module, stored_entry, sync

OWNER = os.getuid()
SOURCES = {
    'native-probe/gxfp51b7_native.c': b'native',
    'native-probe/gxfp51b7_sealed.c': b'sealed',
    'native-probe/tls_stream.h': b'header',
    'native-probe/engine-service/gxfp51b7_engine_service.c': b'#include "../gxfp51b7_native.c"',
    'native-probe/engine-service/Makefile': b'obj-m += gxfp51b7_engine_service.o\n',
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Fixture:
    def __init__(self, base, release_kernel='7.2.5-3-omarchy'):
        self.project = base / 'release'
        self.store = base / 'kernels'
        self.modules = base / 'modules'
        files = dict(SOURCES)
        files[MODULES['gxfp51b7_engine_service']] = b'release engine'
        files[MODULES['gxfp51b7_sealed']] = b'release sealed'
        files['native-probe/test_frame.c'] = b'test only'
        for relative, data in files.items():
            path = self.project / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        manifest = dict(schema=1, probe='original-engine-service', kernel=release_kernel,
                        checked_files={name: sha(data) for name, data in files.items()})
        (self.project / MANIFEST).parent.mkdir(parents=True)
        (self.project / MANIFEST).write_text(json.dumps(manifest))
        self.manifest = manifest
        self.calls = []

    def install_kernel(self, kernel, headers=True):
        directory = self.modules / kernel
        directory.mkdir(parents=True)
        (directory / 'vmlinuz').write_bytes(b'image')
        if headers:
            (directory / 'build').mkdir()
            (directory / 'build/Makefile').write_bytes(b'')

    def run(self, args, env=None, capture_output=None, text=None, timeout=None, fail=()):
        self.calls.append(args)
        if args[0] == '/usr/bin/make':
            kernel = Path(args[2]).parent.name
            directory = Path(args[3].removeprefix('M='))
            # Builds happen inside the protected store, not under TMPDIR.
            assert directory.is_relative_to(self.store), directory
            if kernel in fail:
                return subprocess.CompletedProcess(args, 2, 'static assertion failed', '')
            assert (directory.parent / 'gxfp51b7_native.c' if directory.name == 'engine-service'
                    else directory / 'gxfp51b7_sealed.c').is_file()
            name = 'gxfp51b7_engine_service' if directory.name == 'engine-service' else 'gxfp51b7_sealed'
            (directory / (name + '.ko')).write_bytes(('built ' + name + ' ' + kernel).encode())
            return subprocess.CompletedProcess(args, 0, '', '')
        if args[0] == '/usr/bin/modinfo':
            kernel = Path(args[-1]).read_text().split()[-1]
            return subprocess.CompletedProcess(args, 0, kernel + ' SMP preempt mod_unload\n', '')
        raise AssertionError(args)

    def sync(self, running='7.2.5-3-omarchy', fail=()):
        return sync(self.project, self.store, self.modules, OWNER,
                    run=lambda *a, **k: self.run(*a, fail=fail, **k), running=running)


class KernelModuleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        os.umask(0o022)
        self.fixture = Fixture(Path(self.temporary.name))

    def tearDown(self):
        self.temporary.cleanup()

    def select(self, name, kernel):
        return select_module(self.fixture.project, name, self.fixture.store, OWNER, kernel)

    def test_release_kernel_uses_release_module_and_manifest_hash(self):
        path, digest = self.select('gxfp51b7_sealed', '7.2.5-3-omarchy')
        self.assertEqual(path, self.fixture.project / MODULES['gxfp51b7_sealed'])
        self.assertEqual(digest, sha(b'release sealed'))

    def test_other_kernel_without_store_is_refused(self):
        with self.assertRaisesRegex(RuntimeError, 'No fingerprint transport module'):
            self.select('gxfp51b7_engine_service', '7.2.8-9-omarchy')

    def test_sync_builds_selects_and_skips_release_kernel(self):
        self.fixture.install_kernel('7.2.5-3-omarchy')
        self.fixture.install_kernel('7.2.11-arch1-1')
        self.assertEqual(self.fixture.sync(), [])
        builds = [call for call in self.fixture.calls if call[0] == '/usr/bin/make']
        self.assertEqual({Path(call[2]).parent.name for call in builds}, {'7.2.11-arch1-1'})
        path, digest = self.select('gxfp51b7_engine_service', '7.2.11-arch1-1')
        self.assertEqual(path.read_bytes(), b'built gxfp51b7_engine_service 7.2.11-arch1-1')
        self.assertEqual(digest, sha(path.read_bytes()))
        record = json.loads((self.fixture.store / '7.2.11-arch1-1/build.json').read_text())
        self.assertNotIn('native-probe/test_frame.c', record['sources'])
        self.assertNotIn(MODULES['gxfp51b7_sealed'], record['sources'])
        # A second run reuses the verified entry instead of rebuilding.
        self.fixture.calls.clear()
        self.assertEqual(self.fixture.sync(), [])
        self.assertEqual(self.fixture.calls, [])

    def test_entry_from_other_sources_is_refused_and_rebuilt(self):
        self.fixture.install_kernel('7.2.11-arch1-1')
        self.fixture.sync()
        path = self.fixture.store / '7.2.11-arch1-1/build.json'
        record = json.loads(path.read_text())
        record['sources']['native-probe/gxfp51b7_native.c'] = '0' * 64
        path.write_text(json.dumps(record))
        with self.assertRaises(RuntimeError):
            self.select('gxfp51b7_sealed', '7.2.11-arch1-1')
        self.assertEqual(self.fixture.sync(), [])
        self.select('gxfp51b7_sealed', '7.2.11-arch1-1')

    def test_unprotected_store_is_refused(self):
        self.fixture.install_kernel('7.2.11-arch1-1')
        self.fixture.sync()
        (self.fixture.store / '7.2.11-arch1-1').chmod(0o775)
        with self.assertRaises(RuntimeError):
            self.select('gxfp51b7_sealed', '7.2.11-arch1-1')

    def test_changed_release_source_is_not_built(self):
        self.fixture.install_kernel('7.2.11-arch1-1')
        (self.fixture.project / 'native-probe/tls_stream.h').write_bytes(b'changed')
        self.assertEqual(self.fixture.sync(), ['7.2.11-arch1-1'])
        self.assertFalse((self.fixture.store / '7.2.11-arch1-1').exists())

    def test_build_failure_and_missing_headers_are_reported_not_raised(self):
        self.fixture.install_kernel('7.3.0-1-omarchy')
        self.fixture.install_kernel('7.2.11-arch1-1', headers=False)
        self.assertEqual(self.fixture.sync(fail=('7.3.0-1-omarchy',)),
                         ['7.2.11-arch1-1', '7.3.0-1-omarchy'])
        self.assertEqual([path.name for path in self.fixture.store.iterdir() if not path.name.startswith('.')], [])
        problems = check(self.fixture.project, self.fixture.store, self.fixture.modules, OWNER,
                         running='7.2.5-3-omarchy')
        self.assertEqual(len(problems), 2)

    def test_prune_keeps_running_kernel_after_its_package_is_replaced(self):
        self.fixture.install_kernel('7.2.11-arch1-1')
        self.fixture.install_kernel('7.2.8-9-omarchy')
        self.fixture.sync()
        # Upgrade removes the running arch kernel's files before the reboot.
        for path in sorted((self.fixture.modules / '7.2.11-arch1-1').rglob('*'), reverse=True):
            path.rmdir() if path.is_dir() else path.unlink()
        (self.fixture.modules / '7.2.11-arch1-1').rmdir()
        self.fixture.sync(running='7.2.11-arch1-1')
        self.assertTrue((self.fixture.store / '7.2.11-arch1-1').is_dir())
        self.fixture.sync(running='7.2.8-9-omarchy')
        self.assertFalse((self.fixture.store / '7.2.11-arch1-1').exists())
        self.assertTrue((self.fixture.store / '7.2.8-9-omarchy').is_dir())

    def test_damaged_stored_module_is_refused_and_rebuilt(self):
        self.fixture.install_kernel('7.2.11-arch1-1')
        self.fixture.sync()
        module = self.fixture.store / '7.2.11-arch1-1/gxfp51b7_sealed.ko'
        module.write_bytes(b'truncated')
        with self.assertRaises(RuntimeError):
            self.select('gxfp51b7_sealed', '7.2.11-arch1-1')
        self.assertEqual(len(check(self.fixture.project, self.fixture.store, self.fixture.modules, OWNER,
                                   running='7.2.5-3-omarchy')), 1)
        self.assertEqual(self.fixture.sync(), [])
        self.select('gxfp51b7_sealed', '7.2.11-arch1-1')

    def test_malformed_record_and_leftovers_do_not_stop_sync(self):
        self.fixture.install_kernel('7.2.11-arch1-1')
        self.fixture.install_kernel('7.2.8-9-omarchy')
        self.fixture.sync()
        (self.fixture.store / '7.2.11-arch1-1/build.json').write_text('[]')
        (self.fixture.store / '.stage-leftover').mkdir()
        (self.fixture.store / '.kbuild-leftover').mkdir()
        self.assertEqual(self.fixture.sync(), [])
        self.select('gxfp51b7_sealed', '7.2.11-arch1-1')
        self.assertEqual(sorted(path.name for path in self.fixture.store.iterdir()),
                         ['.lock', '7.2.11-arch1-1', '7.2.8-9-omarchy'])

    def test_unsafe_kernel_names_are_refused(self):
        for kernel in ('../release', '', '.hidden', 'a/b'):
            with self.subTest(kernel=kernel), self.assertRaises(RuntimeError):
                stored_entry(self.fixture.manifest, kernel, self.fixture.store, OWNER)


if __name__ == '__main__':
    unittest.main()
