<#
.SYNOPSIS
  Moves a dedicated disposable WinForms test window on the virtual display and checks fresh frames.
.DESCRIPTION
  Creates only its own window and disposes it in finally. Does not launch, move or terminate Notepad.
  The full test window stays inside the virtual desktop rectangle at every supported resolution.
#>
[CmdletBinding()]
param(
    [ValidateRange(2, 600)][int]$Seconds = 5,
    [ValidateRange(1, 1000)][int]$IntervalMs = 15
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\common.ps1"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
if (-not ('OpenSidecar.ProbeWindow' -as [type])) {
    Add-Type -ReferencedAssemblies System.Windows.Forms,System.Drawing -TypeDefinition @"
using System;
using System.Windows.Forms;
using System.Runtime.InteropServices;
namespace OpenSidecar {
    public sealed class ProbeWindow : Form {
        protected override bool ShowWithoutActivation { get { return true; } }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct MI { public int cbSize, l, t, r, b, wl, wt, wr, wb, flags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string device; }
        [DllImport("user32.dll")] private static extern IntPtr MonitorFromWindow(IntPtr h, uint flags);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern bool GetMonitorInfo(IntPtr m, ref MI info);
        public string MonitorDevice() {
            var info = new MI(); info.cbSize = Marshal.SizeOf(info);
            return GetMonitorInfo(MonitorFromWindow(Handle, 2), ref info) ? info.device : "";
        }
    }
}
"@
}
$display = Get-OpenSidecarDisplay
if (!$display -or !$display.AttachedToDesktop) { throw 'OpenSidecar display is not extended.' }
$mode = [OpenSidecar.DisplayInterop]::Current($display.DeviceName)
$form = New-Object OpenSidecar.ProbeWindow
$monitor = ''
$started = Get-Date
try {
    $form.Text = 'OpenSidecar validation window'
    $form.StartPosition = 'Manual'
    $form.ShowInTaskbar = $false
    $form.Size = New-Object Drawing.Size ([Math]::Min(640, [int]$mode.dmPelsWidth - 40)),([Math]::Min(400, [int]$mode.dmPelsHeight - 40))
    $form.Location = New-Object Drawing.Point ($mode.dmPositionX + 20),($mode.dmPositionY + 20)
    $form.Show()
    $deadline = (Get-Date).AddSeconds($Seconds)
    $travel = [Math]::Max(1, [int]$mode.dmPelsWidth - $form.Width - 40)
    for ($i = 0; (Get-Date) -lt $deadline; $i++) {
        if ($form.IsDisposed) { throw 'Test window closed before completion.' }
        $form.Location = New-Object Drawing.Point ($mode.dmPositionX + 20 + (($i * 5) % $travel)),($mode.dmPositionY + 20)
        $form.BackColor = [Drawing.Color]::FromArgb(40 + ($i % 180), 80, 150)
        [Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds $IntervalMs
    }
    $monitor = $form.MonitorDevice()
    Start-Sleep -Seconds 2
} finally {
    $form.Dispose()
}
# Timestamp-based selection tolerates log rotation and does not mistake old startup frames for fresh frames.
$frameLines = @(foreach ($path in @("$LogRoot\OpenSidecarDriver.1.log", $DriverLog)) {
    if (Test-Path $path) {
        foreach ($line in Get-Content -LiteralPath $path) {
            if ($line -match ' (FirstFrame|FrameStats) ' -and $line.Length -ge 23) {
                $time = [datetime]::ParseExact($line.Substring(0,23), 'yyyy-MM-dd HH:mm:ss.fff', $null)
                if ($time -ge $started -and $line -match ("size={0}x{1}( |$)" -f $mode.dmPelsWidth,$mode.dmPelsHeight)) { $line }
            }
        }
    }
})
Write-Output "Test window monitor: $monitor (expected $($display.DeviceName)); fresh frame records: $($frameLines.Count)"
if ($frameLines) { Write-Output "Last frame: $($frameLines[-1])" }
if ($monitor -ne $display.DeviceName -or !$frameLines) { throw 'Window placement or fresh frame check failed.' }
Write-Output 'RESULT: PASS - dedicated window on virtual monitor, fresh frames received, test window disposed.'
exit 0
