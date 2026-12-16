#!/usr/bin/perl
# The advice given when a WAF or proxy sits in front of the server. Uses tiny stand-ins for
# Koha's modules (t/stubs) so it runs without Koha. Run from plugin/: prove -I. -It/lib t/
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/stubs";
use Test::More;
use Koha::Plugin::Pro::Koha::TunnelPlus;

my $p = bless {}, 'Koha::Plugin::Pro::Koha::TunnelPlus';
my %s = ( listen_port => 51820, endpoint_host => 'vpn.example.org' );

is scalar( my @none = $p->_proxy_checks( { %s, upstream_proxy => '' } ) ), 0, 'no proxy, no advice';

my @c = $p->_proxy_checks( { %s, upstream_proxy => 'bunkerweb', upstream_proxy_name => 'Example Hosting' } );
my ($udp) = grep { $_->{id} eq 'proxy_udp' } @c;
like $udp->{admin_action}, qr/ask Example Hosting to forward UDP port 51820 straight to this Koha server, bypassing the BunkerWeb WAF/;
like $udp->{admin_action}, qr/vpn\.example\.org resolves/;
is $udp->{status}, 'info', 'a reminder: it cannot be checked from inside the server';
my @seen = $p->_proxy_checks( { %s, upstream_proxy => 'bunkerweb' }, 1 );
is( ( grep { $_->{id} eq 'proxy_udp' } @seen )[0]{status}, 'ok', 'confirmed once a device has connected' );
ok( ( grep { $_->{id} eq 'proxy_staff_path' && $_->{status} eq 'ok' } @c ), 'staff path explained, not an action' );

@c = $p->_proxy_checks( { %s, upstream_proxy => 'cloudflare' } );
like $c[0]{admin_action}, qr/DNS only/;

done_testing;
