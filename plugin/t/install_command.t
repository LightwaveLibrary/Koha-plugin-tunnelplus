#!/usr/bin/perl
# The one command the administrator runs. Run from plugin/: prove -I. -It/lib t/
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/stubs";
use Test::More;
use Koha::Plugin::Pro::Koha::TunnelPlus;

no warnings 'redefine';
local *Koha::Plugin::Pro::Koha::TunnelPlus::instance_name = sub {'library'};
my $p = Koha::Plugin::Pro::Koha::TunnelPlus->new( {} );
is $p->install_command,
    'sudo sh /var/lib/koha/library/plugins/Koha/Plugin/Pro/Koha/TunnelPlus/server/install.sh --instance library',
    'points at the installer Koha unpacked';
like $p->remove_command, qr{^echo '\{"confirm": "library"\}' \| sudo /usr/local/sbin/tunnelplus-helper --instance library uninstall$};
done_testing;
