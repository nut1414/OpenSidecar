#!/usr/bin/perl
# Read ndjson `log show` output from stdin and emit categorized milestones.
# Never emit message bodies, identifiers, or correlation tokens.
use strict;
use warnings;
use JSON::PP qw(decode_json);

my $log_window = shift @ARGV // 'bounded-window';
die "invalid log-window label\n" unless $log_window =~ /^[A-Za-z0-9_-]{1,48}$/;
my $summary_mode = shift @ARGV // '';
die "invalid output mode\n" unless $summary_mode eq '' || $summary_mode eq 'summary-only';
my $summary_only = $summary_mode eq 'summary-only';
my %counts;
my %process_kind_counts;
my %minute_counts;
my $printed = 0;
my $input_records = 0;
my $valid_json_records = 0;
my $object_records = 0;
my $event_records = 0;
my $malformed_records = 0;
my $max_events = 240;
$| = 1; # Keep the bounded remote report current while the attempt is running.

while (my $line = <STDIN>) {
    $input_records++;
    my $event = eval { decode_json($line) };
    if ($@) {
        $malformed_records++;
        next;
    }
    $valid_json_records++;
    next if ref($event) ne 'HASH';
    $object_records++;
    my $message = $event->{eventMessage};
    my $process = $event->{process};
    if (!defined($process) || ref($process) || $process eq '') {
        $process = $event->{processImagePath};
    }
    my $timestamp = $event->{timestamp};
    next if !defined($message) || ref($message) ||
        !defined($process) || ref($process);
    $event_records++;
    # Keep only fixed process labels. A process basename is not inherently
    # safe to emit: arbitrary names can contain device/session identifiers.
    my $reported_process = 'other';
    for my $known_process (qw(SidecarDisplayAgent SidecarRelay rapportd)) {
        if ($process eq $known_process ||
            $process =~ m{(?:^|/)\Q$known_process\E$}) {
            $reported_process = $known_process;
            last;
        }
    }
    $process = $reported_process;
    my $safe_timestamp = '';
    if (defined($timestamp) && !ref($timestamp) && length($timestamp) <= 40 &&
        $timestamp =~ /\A(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\z/) {
        $safe_timestamp = $1;
    }

    my $kind;
    if ($message =~ /Error didAccept:\s*stream is nil while opening stream for the video stream/i) {
        $kind = 'VIDEO_OPEN_NIL_TEXT_MATCH';
    } elsif ($message =~ /Display Stream Ready\s*\(/i) {
        $kind = 'DISPLAY_STREAM_READY_TEXT_MATCH';
    } elsif ($message =~ /AVCVideoStream/i) {
        $kind = $message =~ /didSucceed\s*=\s*1/i ? 'AVC_STREAM_SUCCESS'
            : $message =~ /didSucceed\s*=\s*0/i ? 'AVC_STREAM_FAILURE'
            : $message =~ /didStart/i ? 'AVC_STREAM_START' : 'AVC_STREAM_EVENT';
    } elsif ($message =~ /Has a real display:\s*(true|false)/i) {
        $kind = 'REAL_DISPLAY_' . uc($1);
    } elsif ($message =~ /Display Sleep:\s*(true|false)/i) {
        $kind = 'DISPLAY_SLEEP_' . uc($1);
    } elsif ($message =~ /SidecarErrorDomain/i) {
        $kind = 'SIDECAR_ERROR_TEXT_MATCH';
    } elsif ($message =~ /NWClientID/i) {
        $kind = 'NWCLIENTID_EVENT';
    } elsif ($message =~ /_sessionStart/i) {
        $kind = 'SESSION_START_EVENT';
    } elsif ($message =~ /_streamStart/i) {
        $kind = 'STREAM_START_EVENT';
    } elsif ($message =~ /_systemInfo/i) {
        $kind = 'SYSTEM_INFO_EVENT';
    } elsif ($message =~ /\b(admission|admitted|authorize|authorization|acceptSession|sessionAccepted)\b/i) {
        $kind = 'ADMISSION_RELATED_EVENT';
    } elsif ($message =~ /\b(display.?init|initDisplay|displayConfiguration|displayMode)\b/i) {
        $kind = 'DISPLAY_INIT_RELATED_EVENT';
    } elsif ($message =~ /HIDRelay/i) {
        $kind = 'HIDRELAY_EVENT';
    } elsif ($message =~ /first.*frame|frame.*received|didReceiveFrame/i) {
        $kind = 'VIDEO_FRAME_EVENT';
    } elsif ($message =~ /\b(offer|codec|H264|HEVC|RTP|SRTP|low.?latency|bitrate|frame.?rate)\b/i) {
        $kind = 'MEDIA_PROFILE_RELATED_EVENT';
    } else {
        next;
    }

    $counts{$kind}++;
    $process_kind_counts{"$process/$kind"}++;
    if ($safe_timestamp =~ /\A(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d):/) {
        $minute_counts{"$1T$2"}++;
    }
    if (!$summary_only && $printed < $max_events && $safe_timestamp ne '') {
        print "$safe_timestamp [$process] $kind\n";
        $printed++;
    }
}

my $whitelisted_events = 0;
for my $count (values %counts) {
    $whitelisted_events += $count;
}
# Do not echo caller-controlled labels into the sanitized report.
print "window=bounded printed_events=$printed capped=" .
    ((!$summary_only && $printed == $max_events) ? 'true' : 'false') .
    " input_records=$input_records valid_json_records=$valid_json_records " .
    "object_records=$object_records event_records=$event_records " .
    "malformed_records=$malformed_records " .
    "whitelisted_events=$whitelisted_events\n";
my @kind_counts = map { $_ . ':' . $counts{$_} } sort keys %counts;
my @process_kind_counts = map { $_ . ':' . $process_kind_counts{$_} }
    sort keys %process_kind_counts;
print 'event_kind_counts=' . (@kind_counts ? join(',', @kind_counts) : 'none') . "\n";
print 'process_event_counts=' .
    (@process_kind_counts ? join(',', @process_kind_counts) : 'none') . "\n";
my @minute_counts = map { $_ . ':' . $minute_counts{$_} } sort keys %minute_counts;
print 'minute_event_counts=' . (@minute_counts ? join(',', @minute_counts) : 'none') . "\n";
print "event_semantics=message_text_keyword_matches_only;not_authenticated_traffic_or_protocol_stage_evidence\n";
