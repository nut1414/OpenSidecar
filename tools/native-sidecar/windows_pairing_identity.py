"""Read the Windows adapter addresses used for truthful Companion self-info."""
import json
import os
import platform
import subprocess
import argparse
from pathlib import Path


_POWERSHELL = r'''
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.NetworkInformation
$items = @()
foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
    $kind = $nic.NetworkInterfaceType.ToString()
    if ($kind -notin @('Ethernet', 'Wireless80211')) { continue }
    if ($nic.Description -match '(?i)wi-fi direct|filter|bluetooth|loopback|teredo|wan miniport') { continue }
    $bytes = $nic.GetPhysicalAddress().GetAddressBytes()
    if ($bytes.Length -ne 6) { continue }
    $gateways = @($nic.GetIPProperties().GatewayAddresses | Where-Object {
        $_.Address.ToString() -notin @('0.0.0.0', '::')
    })
    $items += [pscustomobject]@{
        kind = $kind
        name = $nic.Name
        description = $nic.Description
        up = ($nic.OperationalStatus.ToString() -eq 'Up')
        gateway = ($gateways.Count -gt 0)
        mac = (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
    }
}
[pscustomobject]@{interfaces = $items} | ConvertTo-Json -Depth 4 -Compress
'''


def parse_mac(value):
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str):
        text = value.replace(':', '').replace('-', '').replace('.', '')
        if len(text) != 12 or any(c not in '0123456789abcdefABCDEF' for c in text):
            raise ValueError('Invalid adapter address')
        raw = bytes.fromhex(text)
    else:
        raise ValueError('Invalid adapter address')
    if len(raw) != 6 or raw == bytes(6) or raw[0] & 1:
        raise ValueError('Invalid adapter address')
    return raw


def _choose_unique(candidates, label):
    if len(candidates) == 1:
        return candidates[0]
    active = [item for item in candidates if item.get('up') is True]
    if len(active) == 1:
        return active[0]
    raise ValueError('Ambiguous ' + label + ' adapter')


def select_pairing_macs(interfaces):
    candidates = []
    for item in interfaces:
        if not isinstance(item, dict):
            continue
        description = item.get('description', '')
        if not isinstance(description, str) or any(token in description.lower() for token in
                ('wi-fi direct', 'filter', 'bluetooth', 'loopback', 'teredo', 'wan miniport')):
            continue
        if item.get('kind') not in ('Ethernet', 'Wireless80211'):
            continue
        candidates.append({**item, 'mac_bytes': parse_mac(item.get('mac'))})

    ethernet = [item for item in candidates if item['kind'] == 'Ethernet']
    wifi = [item for item in candidates if item['kind'] == 'Wireless80211']
    wifi_item = _choose_unique(wifi, 'Wi-Fi') if wifi else None

    gateway_ethernet = [item for item in ethernet if item.get('gateway') is True]
    if gateway_ethernet:
        primary = _choose_unique(gateway_ethernet, 'primary Ethernet')
    elif wifi_item and wifi_item.get('up') is True and wifi_item.get('gateway') is True:
        # A Surface can have several active virtual Ethernet adapters without
        # a default route. Use the measured Wi-Fi route in that case.
        primary = wifi_item
    elif ethernet:
        primary = _choose_unique(ethernet, 'Ethernet')
    elif wifi_item:
        # Apple GetPrimaryMACAddress falls back to its Wi-Fi Gestalt values
        # when EthernetMacAddress is unavailable.
        primary = wifi_item
    else:
        raise ValueError('No usable primary host adapter')

    result = {'mac': primary['mac_bytes']}
    if wifi_item:
        result['wifiMAC'] = wifi_item['mac_bytes']
    return result


def read_windows_pairing_macs():
    if os.name != 'nt':
        raise OSError('Windows adapter inventory required')
    powershell = os.path.join(os.environ.get('WINDIR', r'C:\Windows'),
                              'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
    completed = subprocess.run(
        [powershell, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
         '-Command', _POWERSHELL],
        capture_output=True, text=True, timeout=15, check=False,
    )
    if completed.returncode != 0:
        raise OSError('Windows adapter inventory unavailable')
    try:
        report = json.loads(completed.stdout)
        interfaces = report['interfaces']
    except (ValueError, KeyError, TypeError) as error:
        raise ValueError('Invalid Windows adapter inventory') from error
    if not isinstance(interfaces, list):
        raise ValueError('Invalid Windows adapter inventory')
    return select_pairing_macs(interfaces)


def build_pairing_self_info(name, macs):
    if not isinstance(name, str) or not name or len(name.encode('utf-8')) > 128 or any(
            ord(char) < 0x20 or ord(char) == 0x7f for char in name):
        raise ValueError('Invalid host name')
    if not isinstance(macs, dict) or 'mac' not in macs or set(macs) - {'mac', 'wifiMAC'}:
        raise ValueError('Invalid adapter inventory')
    result = {'name': name, 'mac': parse_mac(macs['mac']).hex()}
    if 'wifiMAC' in macs:
        result['wifiMAC'] = parse_mac(macs['wifiMAC']).hex()
    return result


def main():
    parser = argparse.ArgumentParser(description='Write measured host identity fields for the native Companion Pair-Setup client.')
    parser.add_argument('--write-native-self-info', action='store_true', required=True)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[2]
    output = args.output or repo / 'artifacts/usb-debug/native-self-info.json'
    output.parent.mkdir(parents=True, exist_ok=True)
    value = build_pairing_self_info(platform.node(), read_windows_pairing_macs())
    # Exclusive creation prevents silently replacing an existing operator input.
    with output.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, ensure_ascii=True, separators=(',', ':'))
        stream.write('\n')
    print(json.dumps({'written': True, 'path': str(output), 'contains_mac_fields': True}))


if __name__ == '__main__':
    main()
