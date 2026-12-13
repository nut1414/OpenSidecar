# Shared macOS lab SSH resolution for the optional Mac-side capture helpers.
# Set OPENSIDECAR_MAC_SSH_TARGET (for example user@mac-host) and
# OPENSIDECAR_MAC_SSH_KEY (private key path) before using them.

function Resolve-MacSshConnection {
    param([string]$Target, [string]$KeyPath)
    if (!$Target) { $Target = $env:OPENSIDECAR_MAC_SSH_TARGET }
    if (!$Target) {
        throw 'Set OPENSIDECAR_MAC_SSH_TARGET (user@host) or pass the matching Mac target parameter.'
    }
    if (!$KeyPath) { $KeyPath = $env:OPENSIDECAR_MAC_SSH_KEY }
    if (!$KeyPath) { $KeyPath = Join-Path $env:USERPROFILE '.ssh\id_ed25519' }
    if (!(Test-Path -LiteralPath $KeyPath -PathType Leaf)) {
        throw "SSH private key not found: $KeyPath. Set OPENSIDECAR_MAC_SSH_KEY or pass the matching key parameter."
    }
    $ssh = Join-Path $env:WINDIR 'System32\OpenSSH\ssh.exe'
    if (!(Test-Path -LiteralPath $ssh -PathType Leaf)) { $ssh = 'ssh' }
    return [pscustomobject]@{ Target = $Target; KeyPath = $KeyPath; Ssh = $ssh }
}
