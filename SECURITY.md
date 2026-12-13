# Security policy

## Do not report secrets in public issues

Never attach identity captures, DPAPI blobs, pairing records, private keys,
raw device logs, UDIDs, serial numbers, or network captures that contain
device identifiers. Redact or hash values before sharing.

## Reporting a vulnerability

Open a private security advisory on GitHub (Security -> Advisories -> Report a
vulnerability) instead of a public issue. Include:

- a short description and affected component,
- the commit or release,
- reproduction steps that do not contain secrets,
- the impact you observed.

## Scope notes

This project intentionally performs privileged operations:

- a kernel-mode USB diagnostic driver,
- a UMDF virtual display driver,
- USB configuration/mode changes,
- local credential import protected by Windows DPAPI.

Security reports about these components are welcome. Reports that require an
attacker to already have administrator rights on the test machine are usually
out of scope unless they cross a documented privilege boundary.

## Credential model

The Mac identity capture is a user-initiated export of the user's own local
Rapport identity. The Windows import stores the private key with the current
user's DPAPI. The project does not upload credentials, contact a remote service,
or include any credential in the repository. Treat the capture as a secret.
