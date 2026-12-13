#Requires -Version 7.0
<#
.SYNOPSIS
  Maintainer pre-publication scan for personal or secret material.

.DESCRIPTION
  Scans tracked text files for common personal paths, lab tokens, private IP
  addresses, and private-key markers. Test fixtures under tools/*/test_*.py and
  the vendored libsodium tree are excluded. This is a backstop, not a guarantee.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
    if (!(Test-Path '.git')) { throw 'Run from a Git checkout.' }
    $files = @(git ls-files | Where-Object {
        $_ -notlike 'external/libsodium/*' -and
        $_ -notmatch '(^|/)test_[^/]*\.py$' -and
        $_ -notmatch '(^|/)UiSelfTest\.cpp$' -and
        $_ -match '\.(ps1|psm1|py|md|cpp|h|c|json|sln|vcxproj|inf|txt|sh|m|pl|html|css|js)$'
    })
    $octet = '(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
    $privateIp = "(?:192\.168|10|172\.(?:1[6-9]|2[0-9]|3[01]))\.$octet\.$octet\.$octet\b"
    $rules = [ordered]@{
        'personal-path'   = 'C:\\\\Users\\\\[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+'
        'lab-ssh-target'  = '(?:^|[\s''"(])(?:ssh|scp|sftp|rsync)\s+[^\r\n]*?(?<![\w@.-])(?!you@)[a-z0-9._-]+@[a-z0-9][a-z0-9.-]*\b|(?<![\w@.-])(?!you@)[a-z0-9._-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:local|lan|internal)\b'
        'lab-hostname'    = '(?-i)(?<![\w#/.-])(?!macos-lab\b|your-mac\b|own-mac\b)[a-z0-9]+(?:-[a-z0-9]+)*-(?:mac|vm)\b(?![-\w.])'
        'email-address'   = '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
        'private-ip'      = $privateIp
        'private-key'     = 'BEGIN [A-Z ]*PRIVATE KEY|ssh-(?:rsa|ed25519)\s+AAAA'
        'pinned-signer'   = '(?i)(?:signer|thumbprint|certificate)[^\r\n]{0,60}\b[0-9a-f]{40}\b'
    }
    $findings = @()
    foreach ($file in $files) {
        $lines = @(Get-Content -LiteralPath $file -ErrorAction SilentlyContinue)
        if (!$lines.Count) { continue }
        for ($i = 0; $i -lt $lines.Count; $i++) {
            foreach ($name in $rules.Keys) {
                if ($lines[$i] -match $rules[$name]) {
                    $findings += [pscustomobject]@{
                        Rule = $name; File = $file; Line = $i + 1
                        Preview = ($lines[$i].Trim() -replace '\s+', ' ').Substring(0,
                            [Math]::Min(120, ($lines[$i].Trim() -replace '\s+', ' ').Length))
                    }
                }
            }
        }
    }
    if ($findings.Count) {
        $findings | Format-Table -AutoSize -Wrap
        throw "Scan found $($findings.Count) potential issue(s). Review before publishing."
    }
    Write-Host "Scan clean: $($files.Count) text files checked."
}
finally {
    Pop-Location
}
