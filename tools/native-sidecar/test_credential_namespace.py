import tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from credential_provider import load_for_companion,validate
from credential_store import device_directory
import test_rp_verify_probe as reference

class CredentialNamespaceTests(unittest.TestCase):
    def test_current_device_namespace_is_authoritative_even_when_empty(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder); current=device_directory(root,'b'*64)
            current.mkdir(parents=True)
            (root/'legacy.result.dpapi').write_bytes(b'legacy fixture')
            with patch('credential_provider.load',side_effect=ValueError('No current result')) as loader:
                with self.assertRaises(ValueError):load_for_companion(root,'b'*64)
                loader.assert_called_once_with(current/'companion','b'*64,protocol='companion')

    def test_current_companion_pending_prevents_remote_and_legacy_fallback(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder); current=device_directory(root,'b'*64)
            companion=current/'companion'; companion.mkdir(parents=True)
            (companion/'pending.dpapi').write_bytes(b'pending fixture')
            (current/'remote.result.dpapi').write_bytes(b'remote fixture')
            with patch('credential_provider.load',side_effect=ValueError('Incomplete')) as loader:
                with self.assertRaises(ValueError):load_for_companion(root,'b'*64)
                loader.assert_called_once_with(companion,'b'*64,protocol='companion')

    def test_other_device_namespace_does_not_replace_legacy_current_device(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);device_directory(root,'a'*64).mkdir(parents=True)
            with patch('credential_provider.load',return_value=object()) as loader:
                load_for_companion(root,'b'*64)
                loader.assert_called_once_with(root/'companion','b'*64,protocol='companion')

    def test_protocol_required_for_companion(self):
        record,*_=reference.VerifyTests().record()
        with self.assertRaises(ValueError):validate(record,'measured-binding',protocol='companion')
        record['protocol']='companion'
        with self.assertRaisesRegex(ValueError,'Session-paired Companion identity required'):
            validate(record,'measured-binding',protocol='companion')
        record['pairing_auth_type']=8
        record['peer_identity_category']=13
        client=validate(record,'measured-binding',protocol='companion')
        self.assertEqual(client._auth_type,8)
        client._abort()
        record['protocol']='remotepairing'
        with self.assertRaises(ValueError):validate(record,'measured-binding',protocol='companion')
    def test_absent_companion_namespace_still_never_selects_remote_records(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            with patch('credential_provider.load',return_value=object()) as loader:
                client,context=load_for_companion(root,'b'*64)
                self.assertEqual(context,'companion')
                loader.assert_called_once_with(root/'companion','b'*64,protocol='companion')

    def test_remote_result_is_not_read_or_decrypted_when_companion_is_missing(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            (root/'legacy.result.dpapi').write_bytes(b'not a Companion result')
            with patch('credential_provider.dpapi') as decrypt:
                with self.assertRaisesRegex(ValueError,'Exactly one enrollment result required'):
                    load_for_companion(root,'b'*64)
                decrypt.assert_not_called()
    def test_pending_companion_record_never_falls_back(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);companion=root/'companion';companion.mkdir();(companion/'pending.dpapi').write_bytes(b'protected fixture')
            with patch('credential_provider.load',side_effect=ValueError('Incomplete')) as loader:
                with self.assertRaises(ValueError):load_for_companion(root,'b'*64)
                loader.assert_called_once_with(companion,'b'*64,protocol='companion')
    def test_companion_namespace_selected_without_remote_fallback(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);companion=root/'companion';companion.mkdir();(companion/'result.dpapi').write_bytes(b'protected fixture')
            with patch('credential_provider.load',return_value=object()) as loader:
                client,context=load_for_companion(root,'b'*64);self.assertEqual(context,'companion')
                loader.assert_called_once_with(companion,'b'*64,protocol='companion')

if __name__=='__main__':unittest.main()
