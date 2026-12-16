#!/usr/bin/perl
# Disable and delete must put back every Koha setting TunnelPlus changed, and only those.
# Run from plugin/: prove -I. -It/lib t/
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/stubs";
use Test::More;
use Koha::Plugin::Pro::Koha::TunnelPlus;

sub fresh {
    %C4::Context::PREFS = ( StaffLoginRestrictLibraryByIP => 0, ForceLibrarySelection => 1 );
    %Koha::Libraries::LIBS = ( CPL => '', FFL => '192.168.5.' );
    return Koha::Plugin::Pro::Koha::TunnelPlus->new( {} );
}

subtest 'restores what it changed' => sub {
    my $p = fresh();
    $p->change_koha( pref => 'StaffLoginRestrictLibraryByIP', 1 );
    $p->change_koha( library_ip => 'CPL', '10.66.100.' );
    is $C4::Context::PREFS{StaffLoginRestrictLibraryByIP}, 1;
    is $Koha::Libraries::LIBS{CPL}, '10.66.100.';
    my @r = $p->restore_koha_changes;
    is $C4::Context::PREFS{StaffLoginRestrictLibraryByIP}, 0, 'preference back off';
    ok !length( $Koha::Libraries::LIBS{CPL} // '' ), 'library IP back to empty';
    is scalar @r, 2;
    is_deeply [ $p->restore_koha_changes ], [], 'nothing left to restore';
};

subtest 'leaves alone what was already on' => sub {
    my $p = fresh();
    $p->change_koha( pref => 'ForceLibrarySelection', 1 );    # already on before TunnelPlus
    is_deeply [ $p->restore_koha_changes ], [], 'not recorded';
    is $C4::Context::PREFS{ForceLibrarySelection}, 1, 'still on';
};

subtest 'keeps the first original across several changes' => sub {
    my $p = fresh();
    $p->change_koha( library_ip => 'FFL', '10.66.101.' );
    $p->change_koha( library_ip => 'FFL', '10.66.102.' );
    $p->restore_koha_changes;
    is $Koha::Libraries::LIBS{FFL}, '192.168.5.', 'value from before TunnelPlus';
};

subtest 'does not undo changes made by hand' => sub {
    my $p = fresh();
    $p->change_koha( pref => 'StaffLoginRestrictLibraryByIP', 1 );
    $C4::Context::PREFS{StaffLoginRestrictLibraryByIP} = 'yes, keep it';    # an admin changed it since
    my @r = $p->restore_koha_changes;
    is $C4::Context::PREFS{StaffLoginRestrictLibraryByIP}, 'yes, keep it';
    like $r[0], qr/changed by hand/;
};

subtest 'deleted library' => sub {
    my $p = fresh();
    $p->change_koha( library_ip => 'CPL', '10.66.100.' );
    delete $Koha::Libraries::LIBS{CPL};
    like( ( $p->restore_koha_changes )[0], qr/no longer exists/ );
};

done_testing;
