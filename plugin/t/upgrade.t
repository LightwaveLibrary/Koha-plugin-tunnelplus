#!/usr/bin/perl
# Uploading a newer .kpz must keep everything. Run from plugin/: prove -I. -It/lib t/
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/stubs";
use Test::More;
use Koha::Plugin::Pro::Koha::TunnelPlus;

my $p = Koha::Plugin::Pro::Koha::TunnelPlus->new( {} );
%C4::Context::PREFS = ( StaffLoginRestrictLibraryByIP => 0 );
$p->store_data( { subnet => '10.66.0.0/16', participating_libraries => 'CPL,FFL', admin_email => 'it@example.org',
                  setup_at => 123, server_public_key => 'abc' } );
$p->change_koha( pref => 'StaffLoginRestrictLibraryByIP', 1 );
my %before = %{ $p->{_data} };

my @helper_calls;
no warnings 'redefine';
local *Koha::Plugin::Pro::Koha::TunnelPlus::helper = sub { push @helper_calls, $_[1]; return ( { ok => 1 }, undef ) };
local *Koha::Plugin::Pro::Koha::TunnelPlus::uninstall = sub { fail 'upgrade must never uninstall' };
local *Koha::Plugin::Pro::Koha::TunnelPlus::restore_koha_changes = sub { fail 'upgrade must never restore Koha settings' };

ok $p->upgrade, 'upgrade succeeds';
is_deeply { map { $_ => $p->{_data}{$_} } keys %before }, \%before, 'every setting, the server setup and the change record are kept';
is $C4::Context::PREFS{StaffLoginRestrictLibraryByIP}, 1, 'Koha settings stay as the plugin set them';
is_deeply \@helper_calls, [], 'the VPN server is not touched';

my $v = $Koha::Plugin::Pro::Koha::TunnelPlus::HELPER_VERSION;
is_deeply [ $p->helper_version_check($v) ], [], 'matching helper: nothing to do';
my ($c) = $p->helper_version_check('0.0.1');
like $c->{title}, qr/helper is version 0\.0\.1; this plugin needs \Q$v\E/;
is_deeply [ $p->helper_version_check($v) ], [], 'a plugin-only update does not ask for the server command again, as long as the helper it needs is installed';
like $c->{admin_action}, qr/install\.sh --instance/, 'admin gets the same one-line command';
done_testing;
