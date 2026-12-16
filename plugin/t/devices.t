#!/usr/bin/perl
# Library isolation and device checks that run before anything touches the database.
# Run from plugin/: prove -I. -It/lib t/
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/stubs";
use Test::More;
use Koha::Plugin::Pro::Koha::TunnelPlus;

no warnings 'redefine';
my ( $access, $branch ) = ( 'manage', 'CPL' );
local *Koha::Plugin::Pro::Koha::TunnelPlus::access_level  = sub {$access};
local *Koha::Plugin::Pro::Koha::TunnelPlus::my_branchcode = sub {$branch};

my $p = Koha::Plugin::Pro::Koha::TunnelPlus->new( {} );
$p->store_data( { participating_libraries => 'CPL,FFL', setup_at => 1 } );

subtest 'scope' => sub {
    is $p->scope_branch, 'CPL', 'library staff are limited to their library';
    $access = 'all';
    is $p->scope_branch, undef, 'administrators see every library';
    $access = 'manage';
    local *Koha::Plugin::Pro::Koha::TunnelPlus::my_branchcode = sub {undef};
    is $p->scope_branch, '__none__', 'no library: sees nothing rather than everything';
};

subtest 'add_device refuses before touching anything' => sub {
    my ( $r, $e ) = $p->add_device( name => 'Laptop', branchcode => 'FFL' );
    like $e, qr/only add devices for your own library/, 'other library refused';
    ( $r, $e ) = $p->add_device( name => '   ', branchcode => 'CPL' );
    like $e, qr/Give the device a name/;
    $access = 'all';
    ( $r, $e ) = $p->add_device( name => 'Laptop', branchcode => 'XYZ' );
    like $e, qr/not taking part/, 'non-participating library refused';
    $access = 'none';
    ( $r, $e ) = $p->add_device( name => 'Laptop', branchcode => 'CPL' );
    like $e, qr/permission/;
    $access = 'manage';
};

subtest 'live status' => sub {
    my @d = ( { id => 1, public_key => 'A' }, { id => 2, public_key => 'B' }, { id => 3, public_key => 'C' } );
    $p->_merge_live_status( \@d, { checked_at => 1000, peers => [
        { public_key => 'A', latest_handshake => 990, endpoint => '198.51.100.4:5', rx_bytes => 1, tx_bytes => 2 },
        { public_key => 'B', latest_handshake => 100 },
    ] } );
    ok $d[0]{live}{connected}, 'recent handshake: connected';
    ok !$d[1]{live}{connected}, 'old handshake: not connected';
    ok !$d[2]{live}, 'not on the server';
};

subtest 'reissue' => sub {
    no warnings 'redefine';
    my %row = ( id => 5, name => 'Mac', branchcode => 'CPL', status => 'active', ip => '10.66.100.2', public_key => 'OLD', preshared_key => 'OLDPSK', borrowernumber => undef );
    local *Koha::Plugin::Pro::Koha::TunnelPlus::_device = sub { $_[1] == 5 ? {%row} : undef };
    local *Koha::Plugin::Pro::Koha::TunnelPlus::Enroll::generate_keys = sub { { private_key => 'PRIV', public_key => 'NEW', preshared_key => 'PSK' } };
    local *Koha::Plugin::Pro::Koha::TunnelPlus::Enroll::qr_png = sub { 'data:image/png;base64,x' };
    local *Koha::Plugin::Pro::Koha::TunnelPlus::_audit = sub { };
    my @sql;
    local *C4::Context::FakeDBH::do = sub { shift; push @sql, [@_]; 1 };
    my $sync_error;
    local *Koha::Plugin::Pro::Koha::TunnelPlus::sync_peers = sub { $sync_error };
    $p->store_data( { server_public_key => 'SERVERKEY', subnet => '10.66.0.0/16', endpoint_host => 'vpn.example.org', vpn_dns => 0 } );

    my ( $r, $e ) = $p->reissue_device(9);
    like $e, qr/No such device/, 'other libraries\' devices are invisible';
    ( $r, $e ) = $p->reissue_device(5);
    ok $r->{reissued};
    like $r->{config}, qr/PrivateKey = PRIV/;
    like $r->{config}, qr/Address = 10\.66\.100\.2/, 'same address';
    ok( ( grep { $_->[0] =~ /SET public_key/ && $_->[2] eq 'NEW' } @sql ), 'new keys stored' );
    ok( ( grep { $_->[0] =~ /SET issued_fp/ && $_->[2] eq $p->client_fingerprint } @sql ), 'marked as up to date' );

    @sql = ();
    $sync_error = { message => 'server said no' };
    ( $r, $e ) = $p->reissue_device(5);
    like $e, qr/server said no/;
    ok( ( grep { $_->[0] =~ /SET public_key/ && $_->[2] eq 'OLD' } @sql ), 'old keys put back when the server refuses' );

    my $fp = $p->client_fingerprint;
    $p->store_data( { vpn_dns => 1, staff_url => 'https://staff.example.org' } );
    isnt $p->client_fingerprint, $fp, 'turning on the VPN DNS makes earlier configurations outdated';
};

done_testing;
