#!/usr/bin/perl
# Read `log show --style ndjson` on stdin. Emit only explicit public metadata.
# No message bodies, arbitrary field names, identifiers, or key values survive.
use strict;
use warnings;
use JSON::PP qw(decode_json encode_json);

while (my $line = <STDIN>) {
    my $event = eval { decode_json($line) };
    next if $@ || ref($event) ne 'HASH';
    my $message = $event->{eventMessage};
    next if !defined($message) || ref($message);
    my @methods = $message =~ /(?<![A-Za-z0-9_])(_sessionStart|_streamStart|_systemInfo)(?![A-Za-z0-9_])/g;
    next unless @methods;
    my @verbs = $message =~ /\b(Send|Received|request|response|Request|Response|failed)\b/g;
    # Direction aids for the first-frame session-direction question. These are
    # booleans over well-known, non-secret literals only, computed solely for
    # lines that already matched the method whitelist: the Rapport connection
    # class labels (CLinkCnx = Companion link, RDLink/RDLinkCnx = RemoteDisplay
    # link) and the bare `com.apple.sidecar` service type. The service match
    # deliberately excludes the distinct `com.apple.sidecar-relay...` and
    # `com.apple.sidecar.display` literals. No identifier, port, key, or message
    # body is emitted; an all-false result does not exclude any cause, because
    # the generic log templates may omit these words entirely.
    my $clink = $message =~ /CLinkCnx/ ? JSON::PP::true : JSON::PP::false;
    my $rdlink = $message =~ /RDLink/ ? JSON::PP::true : JSON::PP::false;
    my $srvt_is_sidecar = $message =~ /com\.apple\.sidecar(?![-.0-9A-Za-z_])/
        ? JSON::PP::true : JSON::PP::false;
    my $time = $event->{timestamp} // '';
    $time = '' unless !ref($time) && $time =~ /^\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$/;
    my $path = $event->{processImagePath} // '';
    my $process = !ref($path) && $path =~ m{(?:^|/)(SidecarRelay|SidecarDisplayAgent|rapportd)$} ? $1 : 'other';
    # Other processes can log the diagnostic command itself. Exclude them so
    # a query containing all three method names cannot masquerade as traffic.
    next if $process eq 'other';
    print encode_json({
        timestamp => $time,
        process => $process,
        methods => \@methods,
        verbs => \@verbs,
        # Connection-class and service-type indicators (public literals only).
        clink => $clink,
        rdlink => $rdlink,
        srvt_is_sidecar => $srvt_is_sidecar,
        # These flags describe logged words, not authenticated wire direction.
        wire_direction_verified => JSON::PP::false,
        message_body_omitted => JSON::PP::true,
    }), "\n";
}
