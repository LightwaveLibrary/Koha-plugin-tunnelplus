#!/usr/bin/perl
# Connection sessions from the helper, the activity summaries, and expiry emails.
# Run from plugin/: prove -I. -It/lib t/
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/stubs";
use Test::More;
use Koha::Plugin::Pro::Koha::TunnelPlus;

# A database that records what it's asked to do.
my @sql;
{
    package RecordingDBH;
    sub new { bless {}, shift }
    sub do { shift; push @sql, [@_]; 1 }
    sub selectall_arrayref {
        my ( $s, $q ) = @_;
        return [ { id => 7, branchcode => 'CPL', public_key => 'KEY-A' } ] if $q =~ /SELECT id, branchcode, public_key/;
        return [];
    }
}
no warnings 'redefine';
local *C4::Context::dbh = sub { RecordingDBH->new };

my $p = Koha::Plugin::Pro::Koha::TunnelPlus->new( {} );
my $sent_ack;
local *Koha::Plugin::Pro::Koha::TunnelPlus::helper = sub {
    my ( $self, $cmd, $in ) = @_;
    $sent_ack = $in->{ack};
    return ( { ok => 1, collecting => 1,
        closed => [ { id => 4, public_key => 'KEY-A', started => 1000, last_seen => 1600, endpoint => '198.51.100.23:5', rx_bytes => 10, tx_bytes => 20 },
                    { id => 5, public_key => 'UNKNOWN', started => 1000, last_seen => 1100 } ],
        open   => [ { public_key => 'KEY-A', started => 2000, last_seen => 2100, endpoint => '198.51.100.23:6' } ] }, undef );
};

subtest 'storing sessions' => sub {
    is $p->pull_connections, undef, 'no error';
    is $sent_ack, 0, 'first time: nothing acknowledged yet';
    my @ins = grep { $_->[0] =~ /INSERT INTO .*connections/s } @sql;
    is scalar @ins, 2, 'one finished and one open session stored; the unknown key is ignored';
    is $ins[0][2], 7, 'linked to the device';
    is $ins[0][-1], 0, 'finished';
    is $ins[1][-1], 1, 'open';
    ok( ( grep { $_->[0] =~ /SET is_open = 0 WHERE is_open = 1 AND device_id NOT IN/ } @sql ), 'sessions no longer open are closed' );
    is $p->retrieve_data('connections_ack'), 5, 'highest finished id acknowledged, so the helper can forget them';
    $p->pull_connections;
    is $sent_ack, 5, 'and sent next time';
};

subtest 'activity wording' => sub {
    my $s = \&Koha::Plugin::Pro::Koha::TunnelPlus::_activity_summary;
    is $s->( { action => 'device_revoked', device_name => 'Desk', details => '{"reason":"Lost"}' } ), 'Revoked "Desk": Lost';
    is $s->( { action => 'device_added', device_name => 'Desk', details => '{"ip":"10.66.100.2"}' } ), 'Added "Desk" (10.66.100.2)';
    is $s->( { action => 'something_new' } ), 'something_new', 'unknown actions still show';
    is $s->( { action => 'device_added', details => 'not json' } ), 'Added a device';
};

done_testing;
