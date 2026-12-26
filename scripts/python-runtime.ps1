function Resolve-OpenSidecarPythonExe {
    [CmdletBinding()]
    param([string]$RequestedPath)

    $candidates = @()
    if ($RequestedPath) {
        $command = Get-Command -Name $RequestedPath -CommandType Application -ErrorAction SilentlyContinue
        if ($command) { $candidates += $command.Source }
        else { $candidates += $RequestedPath }
    } else {
        $candidates += Join-Path (Split-Path $PSScriptRoot -Parent) '.venv-native-identity\Scripts\python.exe'
        foreach ($name in 'python.exe', 'python3.exe') {
            $command = Get-Command -Name $name -CommandType Application -ErrorAction SilentlyContinue
            if ($command) { $candidates += $command.Source }
        }
    }

    foreach ($candidate in $candidates) {
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
        try {
            $versionText = (& $candidate -c 'import sys; print(sys.version_info.major, sys.version_info.minor)' 2>$null) -join ''
            if ($LASTEXITCODE -eq 0 -and $versionText -match '^(\d+)\s+(\d+)$' -and
                ([int]$Matches[1] -gt 3 -or ([int]$Matches[1] -eq 3 -and [int]$Matches[2] -ge 10))) {
                return [IO.Path]::GetFullPath($candidate)
            }
        } catch { }
    }

    throw 'Python 3.10 or newer was not found. Pass a valid -PythonExe or install Python.'
}
