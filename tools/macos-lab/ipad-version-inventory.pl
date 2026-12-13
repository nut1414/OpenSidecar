#!/usr/bin/perl
# Read-only usbmux ListDevices + Lockdown GetValue. Never reads pairing records.
# Uses macOS builtin Perl/plutil. Only model/OS/build and generic errors emitted.
use strict;
use warnings;
use IO::Socket::UNIX;
use Socket qw(SOCK_STREAM);
use IPC::Open2;
use JSON::PP qw(decode_json encode_json);

sub read_exact {
    my ($socket, $size) = @_;
    die 'response budget' if $size < 1 || $size > 1048576;
    my $data = '';
    while (length($data) < $size) {
        my $count = sysread($socket, my $part, $size - length($data));
        die 'socket read' unless defined($count) && $count > 0;
        $data .= $part;
    }
    return $data;
}

sub write_all {
    my ($socket, $data) = @_;
    my $offset = 0;
    while ($offset < length($data)) {
        my $count = syswrite($socket, $data, length($data) - $offset, $offset);
        die 'socket write' unless defined($count) && $count > 0;
        $offset += $count;
    }
}

sub plist_json {
    my ($xml) = @_;
    my $pid = open2(my $reader, my $writer, '/usr/bin/plutil', '-convert', 'json', '-o', '-', '-');
    print {$writer} $xml or die 'plist input';
    close($writer) or die 'plist input close';
    my $json = '';
    while (read($reader, my $part, 4096)) {
        $json .= $part;
        die 'plist output budget' if length($json) > 1048576;
    }
    close($reader);
    waitpid($pid, 0);
    die 'plist conversion' if $? != 0;
    return decode_json($json);
}

sub plist {
    return '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>' . $_[0] . '</dict></plist>';
}

my $result;
my $stage = 'arguments';
eval {
    die 'arguments' unless @ARGV == 2 && $ARGV[0] eq '--product-id' &&
        $ARGV[1] =~ /^\d{1,5}$/ && $ARGV[1] > 0 && $ARGV[1] <= 65535;
    my $product = 0 + $ARGV[1];
    local $SIG{ALRM} = sub { die 'inventory timeout' };
    alarm(20);
    $stage = 'usbmux_connect';
    my $socket = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => '/var/run/usbmuxd') or die 'usbmux unavailable';
    binmode($socket);
    my $tag = 0;
    my $mux = sub {
        my ($body) = @_;
        my $xml = plist('<key>ProgName</key><string>OpenSidecarInventory</string>' . $body);
        write_all($socket, pack('V4', length($xml) + 16, 1, 8, ++$tag) . $xml);
        my ($length, $version, $type, $reply_tag) = unpack('V4', read_exact($socket, 16));
        die 'usbmux header' unless $length > 16 && $length <= 1048576 &&
            $version == 1 && $type == 8 && $reply_tag == $tag;
        return plist_json(read_exact($socket, $length - 16));
    };
    $stage = 'list_devices';
    my $list = $mux->('<key>MessageType</key><string>ListDevices</string>');
    die 'device list shape' unless ref($list) eq 'HASH' && ref($list->{DeviceList}) eq 'ARRAY';
    # ListDevices contains identifiers internally; none are printed or saved.
    $stage = 'target_selection';
    my @devices = grep { ref($_) eq 'HASH' && ref($_->{Properties}) eq 'HASH' &&
        ($_->{Properties}{ConnectionType} // '') eq 'USB' &&
        ($_->{Properties}{ProductID} // -1) == $product } @{$list->{DeviceList}};
    die 'one exact USB target required' unless @devices == 1;
    my $id = $devices[0]{DeviceID};
    die 'device id shape' unless defined($id) && $id =~ /^\d+$/ && $id <= 0xFFFFFFFF;
    my $port = unpack('v', pack('n', 62078));
    $stage = 'lockdown_connect';
    my $connected = $mux->('<key>MessageType</key><string>Connect</string>' .
        '<key>DeviceID</key><integer>' . $id . '</integer>' .
        '<key>PortNumber</key><integer>' . $port . '</integer>');
    die 'lockdown connect' unless ref($connected) eq 'HASH' && ($connected->{Number} // -1) == 0;
    my %values;
    for my $key (qw(ProductType ProductVersion BuildVersion)) {
        $stage = 'public_value_' . $key;
        my $xml = plist('<key>Label</key><string>OpenSidecarInventory</string>' .
            '<key>Request</key><string>GetValue</string><key>Key</key><string>' . $key . '</string>');
        write_all($socket, pack('N', length($xml)) . $xml);
        my $length = unpack('N', read_exact($socket, 4));
        die 'lockdown response budget' unless $length > 0 && $length <= 65536;
        my $reply = plist_json(read_exact($socket, $length));
        die 'lockdown reply shape' unless ref($reply) eq 'HASH';
        if (exists($reply->{Error})) {
            my $error = $reply->{Error};
            $values{$key} = { error => !ref($error) && $error =~ /^[A-Za-z_]{1,80}$/ ? $error : 'other' };
        } else {
            my $value = $reply->{Value};
            die 'unexpected version field' if !defined($value) || ref($value) ||
                $value !~ /^[A-Za-z0-9.,_-]{1,80}$/;
            $values{$key} = $value;
        }
    }
    close($socket);
    alarm(0);
    $result = { usb_product_id => $product, values => \%values,
        read_only => JSON::PP::true, pairing_performed => JSON::PP::false };
};
if ($@) {
    print encode_json({ error => 'read_only_usb_inventory_failed', stage => $stage,
                       pairing_performed => JSON::PP::false }), "\n";
    exit 1;
}
print encode_json($result), "\n";
