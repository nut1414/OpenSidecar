import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from credential_store import CredentialStore, device_directory
from credential_provider import load


class DeviceCredentialTests(unittest.TestCase):
    def test_replacement_preserves_legacy_and_other_device_records(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            legacy = root/'legacy.result.dpapi'
            legacy.write_bytes(b'legacy-fixture')
            old = device_directory(root, 'a'*64)
            old.mkdir(parents=True)
            (old/'old.pending.dpapi').write_bytes(b'old-fixture')
            new = device_directory(root, 'b'*64)
            store = CredentialStore(new, 'b'*64)
            self.assertEqual(store.root, new)
            self.assertEqual(legacy.read_bytes(), b'legacy-fixture')
            self.assertEqual((old/'old.pending.dpapi').read_bytes(), b'old-fixture')
            with self.assertRaises(ValueError):
                CredentialStore(old, 'a'*64)

    def test_empty_current_namespace_never_loads_legacy(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/'legacy.result.dpapi').write_bytes(b'legacy-fixture')
            with patch('credential_provider.dpapi') as decrypt:
                with self.assertRaises(ValueError):
                    load(device_directory(root, 'b'*64), 'b'*64)
                decrypt.assert_not_called()

    def test_binding_cannot_escape_namespace(self):
        with tempfile.TemporaryDirectory() as folder:
            for binding in ('../outside', 'A'*64, 'a'*63, 'a'*65, None):
                with self.assertRaises(ValueError):
                    device_directory(folder, binding)


if __name__ == '__main__':
    unittest.main()
