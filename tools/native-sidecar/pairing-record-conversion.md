# Pairing record conversion handoff

Status (2026-11-27): the Mac-side conversion completed with seed slot 2 and
public slot 1. The Windows side independently decrypted and audited the
resulting `identity-pairing-clone.dpapi`: exact import schema and host Ed25519
pair passed. No SSH was used for this check. No M4 or frame result is claimed.
Preservation against the original base was not independently rechecked.

## Offline Windows audit

```powershell
& '.\.venv-native-identity\Scripts\python.exe' tools/native-sidecar/convert_pairing_record.py audit-dpapi `
  --credential '.phase-a-private/pairing-export/identity-pairing-clone.dpapi'
```

Optional `--base-credential <original.dpapi>` also verifies that all non-host
fields match the original. Without it the preservation result is `null`, not
true. The audit writes nothing and emits only status/booleans. It checks the
exact ten-field native import schema, identifier syntax, binding format and
host key consistency. It does not validate a live USB binding, native point
acceptance of the peer key, peer trust provenance or receiver acceptance.

The existing diagnostic USB runner accepts this new file through
`-ImportedCredentialPath` together with the existing bound `-ImportedTargetPath`
and `-NativeImportedVerify`. That runner also requires mode-switch/NCM options
and performs USB operations; it is not an offline check and was not run here.

## 1. Inspect on the Mac

Place `convert_pairing_record.py` and `opack_inspect.py` together in the working
Mac context. Run from that directory:

```sh
python3 convert_pairing_record.py inspect --record "$HOME/pairing-export/selected-record.plist"
```

This requires no cryptography package. Output is limited to field slots,
recognized field names, types and lengths; it omits identifiers and key values.
Unknown field names appear as `unlisted`. It accepts the native plist or the
reader's `opensidecar-selected-keychain-record-v1` envelope. Inputs on macOS must
be owned by the current user with no group/other permissions.

Do not assume the 97-byte blob is a seed/public concatenation. Select the private
and public slots from the decoded structure. If the data has a different format
than the explicitly supported encodings, stop and extend the decoder based on
structural evidence; do not guess offsets.

## 2. Validate and export host identity on the Mac

Use a Python environment with `cryptography`. The command fails closed if that
dependency is missing; it does not install anything. Substitute inspected slot
numbers and the observed encoding/format below (placeholders are not commands
ready to paste):

```sh
python3 convert_pairing_record.py export-host \
  --record "$HOME/pairing-export/selected-record.plist" \
  --seed-slot PRIVATE_SLOT --public-slot PUBLIC_SLOT \
  --encoding bytes --private-format seed \
  --output "$HOME/pairing-export/host-pairing-v1.json"
```

Supported encodings: `bytes` or strict `hex` strings. Supported private formats:
`seed` (32 bytes) or `seed-public` (64 bytes, seed followed by matching public
key). The derived Ed25519 public key must match the selected public field.
The original UUID spelling/case is preserved. The destination directory must
be owned by the current user with mode 0700; the new file is created exclusively
with mode 0600. An existing file is never overwritten.

**The host JSON contains a plaintext private key.** Keep it in the protected
operator workflow; never put it in chat, coordinator, source control or logs.
Transfer only through the authorized credential-transfer mechanism into an
operator-only Windows directory. This script does not perform that transfer or
validate Windows directory ACLs.

## 3. Merge into a new Windows DPAPI credential

Run under the same Windows user that owns the existing DPAPI credential, from
the repository root, with actual protected paths substituted:

```powershell
& '.\.venv-native-identity\Scripts\python.exe' 'tools/native-sidecar/convert_pairing_record.py' merge-dpapi `
  --host-bundle '<protected-host-json>' `
  --base-credential '<existing-operator-import.bin>' `
  --output '<new-pairing-import.bin>'
```

The base must be version 1 / `operator_import` / `companion` with
`operator_supplied_peer_key` trust provenance. Only `host_identifier`,
`host_private_key`, and `host_public_key` change. Peer fields, USB binding and
all other fields are preserved. Output is DPAPI ciphertext, created exclusively.
The tool does not enroll, re-import, contact hardware or delete plaintext files.

## Acceptance evidence still needed

Run the project's existing imported-verify workflow with the new credential
in the authorized hardware context. Pair consistency is only a local check;
a different UUID does not establish the cause of M4 rejection. Record M4 outcome
without identifiers/keys. First frame remains a separate later milestone.

## Synthetic verification

```powershell
& '.\.venv-native-identity\Scripts\python.exe' -m unittest discover -s tools/native-sidecar -p test_convert_pairing_record.py -v
```

Eleven tests passed on 2026-11-27. They cover native/enveloped plist, identifier
case preservation, redacted inspection, supported key formats, mismatches,
slot rejection, preservation of peer data, invalid import rejection and exclusive
DPAPI output creation, exact audit schema and rejection of changes to peer/binding.
DPAPI is mocked in the overwrite test; the actual new credential was separately
decrypted and audited on Windows. Real Mac permissions and receiver acceptance
remain unverified.
