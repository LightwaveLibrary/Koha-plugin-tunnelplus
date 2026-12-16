#!/usr/bin/perl
# The login screen badge. Run from plugin/: prove -I. -It/lib t/
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/stubs";
use Test::More;
use Koha::Plugin::Pro::Koha::TunnelPlus;

my $p = Koha::Plugin::Pro::Koha::TunnelPlus->new( {} );
$p->store_data( { subnet => '10.66.0.0/16', participating_libraries => 'CPL' } );

is $p->intranet_js, '', 'nothing before the VPN is set up';

$p->store_data( { setup_at => 1 } );
local $ENV{REMOTE_ADDR} = '10.66.100.7';
my $js = $p->intranet_js;
like $js, qr/Connected through the VPN/, 'green badge over the VPN';
like $js, qr/tpb-on/;
like $js, qr/getElementById\("loginform"\)/, 'login screen only';
is( () = $js =~ m{</script>}g, 1, 'exactly one closing script tag' );

$ENV{REMOTE_ADDR} = '203.0.113.9';
like $p->intranet_js, qr/protected by the library VPN/, 'neutral badge elsewhere';

$p->store_data( { participating_libraries => '' } );
is $p->intranet_js, '', 'nothing when no library takes part';

done_testing;
