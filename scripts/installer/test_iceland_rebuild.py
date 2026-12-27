# SPDX-License-Identifier: BSD-2-Clause-Patent
"""No network, mounted volumes or real signing material."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import iceland_update as up
import iceland_link as link
import iceland_rebuild as rebuild


class Boundary(unittest.TestCase):
    def test_network_fails_closed_before_open(self):
        with patch.object(up.urllib.request, 'build_opener', side_effect=AssertionError):
            for kind in ('first', 'boot', 'maintenance', 'first-' + 'a'*64):
                for name in ('boot.img', 'resident.img', 'template.bin', 'loader.gz', 'KernelCache',
                             'scratch-data.img', 'UEFI.fd', 'kernel.macho.gpuaddon', '../BootShim', 'ROOT.img'):
                    with self.subTest(kind=kind, name=name), self.assertRaises(up.UpdateError):
                        with up._source(up.REPO, kind, None, name, 10):
                            self.fail()
            for kind in ('maintenance', 'first/../boot', 'other'):
                with self.assertRaises(up.UpdateError):
                    with up._source(up.REPO, kind, None, 'manifest.json', 3000):
                        self.fail()

    def test_never_link_an_assembled_collection_or_wrong_source(self):
        with patch.object(link.subprocess, 'run', side_effect=AssertionError):
            with self.assertRaises(ValueError):
                link.prelink(b'fake', b'not the required cache')

    def test_only_explicit_parts_and_safe_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for filename in ('private.key', 'boot.img', 'template.bin', 'ROOT.img'):
                (directory/filename).write_bytes(b'abc')
                with self.assertRaises(ValueError):
                    rebuild.read_parts(directory, 'boot')
                (directory/filename).unlink()
            for filename in rebuild.names('boot'):
                (directory/filename).write_bytes(b'x')
            (directory/'UEFI.fd').unlink()
            (directory/'UEFI.fd').symlink_to(directory/'KernelCache')
            with self.assertRaises(ValueError):
                rebuild.read_parts(directory, 'boot')


def synthetic_parts():
    from test_iceland_esp import inputs, headers
    shim, uefi = headers()
    return inputs() | {'BootShim': shim, 'UEFI.fd': uefi, 'KernelCache': b'local cache'}


def split(root, kind, parts):
    import json
    private, reviewed = root / 'private' / kind, root / 'reviewed'
    private.mkdir(parents=True)
    reviewed.mkdir()
    for name, data in parts.items():
        ((reviewed if name == 'unixnu.toml' else private) / name).write_bytes(data)
    record = root / 'review.json'
    record.write_text(json.dumps(dict(kind=kind, approved={'unixnu.toml': dict(
        source='https://github.com/example/source', commit='a'*40, license='BSD-2-Clause',
        sha256=rebuild.digest(parts['unixnu.toml']), reviewed=True)})))
    return dict(kind=kind, local=private, reviewed=reviewed, record=record, out=root / 'candidate')


class ComponentDelivery(unittest.TestCase):
    def setUp(self):
        import components_export as export
        import struct
        self.export = export
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.key, self.pub = root / 'signing', root / 'pinned'
        up._openssl('genpkey', '-algorithm', 'ED25519', '-out', self.key)
        self.key.chmod(0o600)
        up._openssl('pkey', '-in', self.key, '-pubout', '-out', self.pub)
        self.parts = synthetic_parts()
        dt = bytes(32) + b'oneplus,opd2513\0oneplus,iceland\0'
        self.parts['board.dtb'] = struct.pack('>II', 0xd00dfeed, len(dt)+8) + dt
        self.args = split(root, 'boot', self.parts)
        self.source = self.args['out']
        self.cache = root / 'stage'
        self.options = dict(public_key=self.pub, current=32)
        self.enterContext(patch.object(rebuild, 'LOCAL', root / 'private'))
        # No Apple files. The real local linker is separately tested against a private build.
        self.enterContext(patch.object(link, 'prelink', side_effect=lambda native, cache: native))
        self.enterContext(patch.object(up.urllib.request, 'build_opener', side_effect=AssertionError))
        self.names = []
        read = up._source

        def transport(repo, kind, offline, name, limit, exact=None):
            if offline is None:
                self.assertEqual((repo, kind), (up.REPO, 'boot'))
                self.assertIn(name, rebuild.DESCRIPTORS | {'unixnu.toml'})
                self.names.append(name)
                offline = self.source
            return read(repo, kind, offline, name, limit, exact)
        self.enterContext(patch.object(up, '_source', transport))

    def create(self):
        self.export.export(**self.args, key=self.key, version=38)
        self.assertEqual({p.name for p in self.source.iterdir()}, rebuild.DESCRIPTORS | {'unixnu.toml'})

    def test_signed_component_update_local_rebuild_and_verify(self):
        import iceland_origin
        self.create()
        info = up.check(**self.options)
        self.assertEqual(set(self.names), rebuild.DESCRIPTORS)
        result = up.stage(self.cache, **self.options, expected_sha256=info['sha256'])
        self.assertEqual(set(self.names), rebuild.DESCRIPTORS | {'unixnu.toml'})
        checked = up.verify(result['directory'], **self.options)
        self.assertEqual(checked['sha256'], info['sha256'])
        data = Path(checked['path']).read_bytes()
        kernel, seed = iceland_origin._update_files(data)
        self.assertEqual((kernel, seed), (self.parts['kernel.macho'], self.parts['scratch-data.img']))

    def test_offline_component_set_no_fallback(self):
        self.create()
        dest = self.cache / 'private'
        self.cache.mkdir()
        args = dict(kind='boot', source=self.source, local=self.args['local'], key=self.pub, out=dest)
        self.export.reconstruct(**args)
        up.verify(dest, **self.options)
        args['out'] = self.cache / 'unused'
        (self.source / 'boot.img').write_bytes(b'no mixed inputs')
        with self.assertRaises(ValueError):
            self.export.reconstruct(**args)
        (self.source / 'recipe.sig').unlink()
        with self.assertRaises((OSError, ValueError, up.UpdateError)):
            self.export.reconstruct(**args)
        self.assertFalse(args['out'].exists())
        self.assertFalse(self.names)

    def test_interrupt_signing_keeps_private_files_out_of_export_parent(self):
        import iceland_sign
        target = self.source.parent / 'separate'
        target.mkdir()
        self.args['out'] = target / 'candidate'
        def stop(**kwargs):
            self.assertFalse(kwargs['image'].is_relative_to(target))
            self.assertFalse(any(p.is_file() for p in target.rglob('*')))
            raise KeyboardInterrupt
        with patch.object(iceland_sign, 'sign', side_effect=stop), self.assertRaises(KeyboardInterrupt):
            self.create()
        self.assertEqual(list(target.iterdir()), [])

    def test_tamper_or_missing_local_component_never_falls_back_to_images(self):
        self.create()
        paths = [self.source / name for name in sorted(rebuild.DESCRIPTORS | {'unixnu.toml'})]
        paths.append(self.args['local'] / 'UEFI.fd')
        for path in paths:
            data = path.read_bytes()
            path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
            with self.subTest(name=path.name), self.assertRaises(up.UpdateError):
                up.stage(self.cache, **self.options)
            path.write_bytes(data)
            self.assertFalse(self.cache.exists() and list(self.cache.iterdir()))
        paths[-1].unlink()
        with self.assertRaises(up.UpdateError):
            up.stage(self.cache, **self.options)
        (self.source / 'boot.img').write_bytes(b'fake')
        with self.assertRaises(ValueError):
            self.export.audit(self.source, self.pub, 'boot', self.export.review(self.args['record'], 'boot'))

    def test_reject_unreviewed_components_before_signing(self):
        import json
        (self.args['reviewed'] / 'resident.img').write_bytes(b'fake')
        with self.assertRaises(ValueError):
            self.create()
        self.assertFalse(self.source.exists())
        record = self.args['record']
        policy = json.loads(record.read_bytes())
        for name in ['resident.img', 'KernelCache', 'boot.img', 'template.bin', 'kernel.macho.trustcache']:
            record.write_text(json.dumps({'kind': 'boot', 'approved': {name: policy['approved']['unixnu.toml']}}))
            with self.assertRaises(ValueError):
                self.export.review(record, 'boot')
        for field, value in [('reviewed', False), ('commit', 'main'), ('license', 'NOASSERTION')]:
            changed = policy['approved']['unixnu.toml'] | {field: value}
            record.write_text(json.dumps({'kind': 'boot', 'approved': {'unixnu.toml': changed}}))
            with self.assertRaises(ValueError):
                self.export.review(record, 'boot')
