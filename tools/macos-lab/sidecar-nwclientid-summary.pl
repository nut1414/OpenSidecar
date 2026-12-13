#!/usr/bin/perl
# Read `log show --style ndjson` on stdin. Emit only aggregate equality counts.
# NWClientID values stay in process memory and are never printed or persisted.
use strict;
use warnings;
use JSON::PP qw(decode_json);

my %ids;
my %counts = (
    named_events => 0,
    parsed_values => 0,
    client_events => 0,
    server_events => 0,
    other_events => 0,
);

while (my $line = <STDIN>) {
    my $event = eval { decode_json($line) };
    next if $@ || ref($event) ne 'HASH';
    my $message = $event->{eventMessage};
    next if !defined($message) || ref($message) || $message !~ /NWClientID/i;

    my $path = $event->{processImagePath} // '';
    next if ref($path);
    my ($process) = $path =~ m{(?:^|/)(SidecarRelay|SidecarDisplayAgent|rapportd)$};
    next unless defined $process;
    $counts{named_events}++;

    my $side = $message =~ /clientUDPNWPath/i ? 'client'
        : $message =~ /serverUDPNWPath/i ? 'server' : 'other';
    $counts{"${side}_events"}++;

    # Only retain a UUID-looking token occurring shortly after the explicit
    # NWClientID label. Normalize in memory so case/hyphen formatting matches.
    my ($value) = $message =~ /NWClientID[^\r\n]{0,80}?([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}|[0-9A-Fa-f]{32})/i;
    next unless defined $value;
    $value = lc($value);
    $value =~ s/-//g;
    $counts{parsed_values}++;
    $ids{$value}{count}++;
    $ids{$value}{client}++ if $side eq 'client';
    $ids{$value}{server}++ if $side eq 'server';
    $ids{$value}{process}{$process} = 1;
}

my $distinct = scalar keys %ids;
my $repeated = 0;
my $cross_path = 0;
my $cross_process = 0;
for my $entry (values %ids) {
    $repeated++ if $entry->{count} > 1;
    $cross_path++ if $entry->{client} && $entry->{server};
    $cross_process++ if scalar(keys %{$entry->{process}}) > 1;
}

print "nwclientid_named_events=$counts{named_events} ";
print "nwclientid_parsed_values=$counts{parsed_values} ";
print "distinct_ids_in_memory=$distinct repeated_id_groups=$repeated ";
print "ids_seen_in_client_and_server_methods=$cross_path ";
print "ids_seen_across_processes=$cross_process ";
print "client_method_events=$counts{client_events} ";
print "server_method_events=$counts{server_events} ";
print "unclassified_path_events=$counts{other_events}\n";
