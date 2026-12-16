#!/usr/bin/perl
# Per-library lockdown, the break-glass unlock, the session guard and the Koha settings checks.
# Run from plugin/: prove -I. -It/lib t/
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/stubs";
use Test::More;
use Koha::Plugin::Pro::Koha::TunnelPlus;

package TestPlugin {
    use parent -norequire, 'Koha::Plugin::Pro::Koha::TunnelPlus';
    our ( @LOCKED, @AUDIT, @MAILS, %DEVICES );
    our %POOLS = ( CPL => '10.66.100.0/24', FFL => '10.66.101.0/24' );
    sub locked_libraries        { my @l = sort @LOCKED; @l }
    sub pools                   { return {%POOLS} }
    sub participating_libraries { my @l = sort keys %POOLS; @l }
    sub _audit                  { shift; push @AUDIT, [@_] }
    sub email_admin             { shift; push @MAILS, [@_]; 1 }
    sub _active_device_count    { $DEVICES{ $_[1] // '' } // 0 }
    sub staff_who_can_choose_library { [] }
}

sub fresh {
    %C4::Context::PREFS = ( StaffLoginRestrictLibraryByIP => 0, ForceLibrarySelection => 0, SessionRestrictionByIP => 1 );
    %C4::Context::CONFIG = ();
    $C4::Context::USERENV = undef;
    %Koha::Libraries::LIBS = ( CPL => '', FFL => '', MPL => '' );
    @TestPlugin::LOCKED = @TestPlugin::AUDIT = @TestPlugin::MAILS = ();
    %TestPlugin::DEVICES = ();
    my $p = TestPlugin->new( {} );
    $p->store_data( { setup_at => time, subnet => '10.66.0.0/16', admin_email => 'it@example.org' } );
    return $p;
}

subtest 'locking a library uses Koha settings, and unlocking puts them back' => sub {
    my $p = fresh();
    @TestPlugin::LOCKED = ('CPL');
    $p->apply_lockdown;
    is $C4::Context::PREFS{StaffLoginRestrictLibraryByIP}, 1;
    is $C4::Context::PREFS{ForceLibrarySelection}, 1, 'required library list at login';
    is $Koha::Libraries::LIBS{CPL}, '10.66.100.', 'library IP field is its VPN block';
    is $Koha::Libraries::LIBS{FFL} // '', '', 'other libraries untouched';

    @TestPlugin::LOCKED = ('FFL');
    $p->apply_lockdown;
    is $Koha::Libraries::LIBS{CPL} // '', '', 'CPL put back';
    is $Koha::Libraries::LIBS{FFL}, '10.66.101.';
    is $C4::Context::PREFS{StaffLoginRestrictLibraryByIP}, 1, 'still on while a library is locked';

    @TestPlugin::LOCKED = ();
    my @r = $p->apply_lockdown;
    is $C4::Context::PREFS{StaffLoginRestrictLibraryByIP}, 0, 'off again';
    is $C4::Context::PREFS{ForceLibrarySelection}, 0;
    is $Koha::Libraries::LIBS{FFL} // '', '';
    is_deeply $p->_ledger, {}, 'nothing left to undo';
};

subtest 'a preference that was already on stays on' => sub {
    my $p = fresh();
    $C4::Context::PREFS{ForceLibrarySelection} = 1;
    @TestPlugin::LOCKED = ('CPL');
    $p->apply_lockdown;
    @TestPlugin::LOCKED = ();
    $p->apply_lockdown;
    is $C4::Context::PREFS{ForceLibrarySelection}, 1;
};

subtest 'disable restores everything, enable brings lockdown back' => sub {
    my $p = fresh();
    @TestPlugin::LOCKED = ('CPL');
    $p->apply_lockdown;
    $p->restore_koha_changes;
    is $C4::Context::PREFS{StaffLoginRestrictLibraryByIP}, 0;
    is $Koha::Libraries::LIBS{CPL} // '', '';
    $p->apply_lockdown;    # what enable() does
    is $Koha::Libraries::LIBS{CPL}, '10.66.100.';
};

subtest 'not ready for lockdown' => sub {
    my $p = fresh();
    my @why = $p->lockdown_problems('CPL');
    like "@why", qr/staff interface/, 'needs the staff interface check';
    like "@why", qr/Enroll at least one device/;
    $p->store_data( { last_preflight => JSON::encode_json( { checks => [
        { id => 'staff_reachable', status => 'ok' }, { id => 'vpn_dns', status => 'ok' } ] } ) } );
    $TestPlugin::DEVICES{CPL} = 1;
    is_deeply [ $p->lockdown_problems('CPL') ], [], 'ready';
};

subtest 'server-side unlock switches lockdown off here too' => sub {
    my $p = fresh();
    @TestPlugin::LOCKED = ('CPL');
    $p->apply_lockdown;
    $C4::Context::PREFS{StaffLoginRestrictLibraryByIP} = 0;    # what the unlock command did
    no warnings 'redefine';
    local *C4::Context::FakeDBH::do = sub { @TestPlugin::LOCKED = () if $_[1] =~ /SET lockdown = 0/; 1 };
    is $p->check_unlock( { unlocked_at => 500 } ), 500;
    is $Koha::Libraries::LIBS{CPL} // '', '', 'library IP field put back';
    is scalar @TestPlugin::MAILS, 1, 'administrator told';
    like $TestPlugin::MAILS[0][1], qr/Lockdown is now off for: CPL/;
    is $p->check_unlock( { unlocked_at => 500 } ), undef, 'only once';
    is $p->check_unlock( {} ), undef;
};

subtest 'session guard' => sub {
    my $p = fresh();
    @TestPlugin::LOCKED = ('CPL');
    $C4::Context::PREFS{StaffLoginRestrictLibraryByIP} = 1;
    $C4::Context::USERENV = { number => 7, id => 'alee', branch => 'CPL' };

    local $ENV{REMOTE_ADDR} = '10.66.100.9';
    is $p->intranet_js( { page => 'circulation.pl' } ), '', 'on the VPN at a locked library: nothing to do';

    $ENV{REMOTE_ADDR} = '203.0.113.9';
    my $js = $p->intranet_js( { page => 'circ/set-library.pl' } );
    like $js, qr/location\.replace\(.*tp_offvpn=CPL/, 'switched into a locked library from outside: signed out';
    is $TestPlugin::AUDIT[-1][0], 'off_vpn_signed_out';
    is scalar @TestPlugin::MAILS, 1;
    like $TestPlugin::MAILS[0][1], qr/switched to CPL with Set library/;
    like $TestPlugin::MAILS[0][1], qr/Koha saw the address 203\.0\.113\.9/;
    $p->intranet_js( { page => 'mainpage.pl' } );
    is scalar @TestPlugin::MAILS, 1, 'one email a day per person and library';

    $C4::Context::USERENV = { number => 7, id => 'alee', branch => 'MPL' };
    $js = $p->intranet_js( { page => 'circ/set-library.pl' } );
    like $js, qr/"CPL"/, 'at an unlocked library: CPL greyed out in the library switcher';
    like $js, qr/VPN only/;
    unlike $js, qr/<\/script>.*<\/script>/s;

    $C4::Context::PREFS{StaffLoginRestrictLibraryByIP} = 0;
    $C4::Context::USERENV = { number => 7, id => 'alee', branch => 'CPL' };
    is $p->intranet_js( {} ), '', 'Koha check off (unlocked): no guard';
};

subtest 'signed-out note on the login page' => sub {
    my $p = fresh();
    $Koha::Libraries::NAMES{CPL} = 'Centerville <Main>';
    local $ENV{QUERY_STRING} = 'tp_offvpn=CPL';
    local $ENV{REMOTE_ADDR}  = '203.0.113.9';
    my $js = $p->intranet_js( {} );
    like $js, qr/You were signed out: Centerville &lt;Main&gt; only allows staff access through the VPN/;
    like $js, qr/Koha sees this computer at 203\.0\.113\.9/, 'the address Koha sees, for troubleshooting';
    local $ENV{HTTP_USER_AGENT} = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15';
    like $p->intranet_js( {} ), qr/iCloud Private Relay/, 'Safari: Private Relay';
    $ENV{HTTP_USER_AGENT} = 'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
    like $p->intranet_js( {} ), qr/In Chrome: .*Use secure DNS/, 'Chrome: secure DNS';
    $ENV{HTTP_USER_AGENT} = 'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 Edg/131.0';
    like $p->intranet_js( {} ), qr/In Edge/;
    $ENV{HTTP_USER_AGENT} = 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0';
    like $p->intranet_js( {} ), qr/In Firefox/;
};

subtest 'Koha settings that work against TunnelPlus' => sub {
    my $p = fresh();
    my %c = map { $_->{id} => $_ } $p->koha_checks( { subnet => '10.66.0.0/16' } );
    is_deeply [ keys %c ], [], 'nothing to say without lockdown';
    $p->store_data( { setup_at => time - 5 * 86400 } );
    %c = map { $_->{id} => $_ } $p->koha_checks( { subnet => '10.66.0.0/16' } );
    is $c{koha_nightly}{status}, 'warn', "Koha's nightly plugin job isn't running";
    $p->store_data( { nightly_at => time } );

    $C4::Context::CONFIG{koha_trusted_proxies} = '10.0.0.0/8 192.0.2.10';
    %c = map { $_->{id} => $_ } $p->koha_checks( { subnet => '10.66.0.0/16' } );
    is $c{koha_trusted_proxies}{status}, 'fail', 'trusted proxies covering the VPN would let anyone claim a VPN address';

    $C4::Context::CONFIG{koha_trusted_proxies} = '192.0.2.10';
    @TestPlugin::LOCKED = ('CPL');
    $Koha::Libraries::LIBS{FFL} = '192.168.5.';
    $C4::Context::PREFS{IndependentBranches} = 1;
    $C4::Context::PREFS{RESTBasicAuth} = 1;
    $C4::Context::PREFS{SessionRestrictionByIP} = 0;
    %c = map { $_->{id} => $_ } $p->koha_checks( { subnet => '10.66.0.0/16' } );
    is $c{koha_trusted_proxies}{status}, 'info';
    is $c{koha_restrict_ip}{status}, 'warn', 'StaffLoginRestrictLibraryByIP turned off by hand';
    like $c{koha_stray_ips}{detail}, qr/FFL \(192\.168\.5\.\)/, 'other library IP fields Koha would start enforcing';
    ok $c{koha_independent};
    ok $c{koha_rest_api};
    ok $c{koha_session_ip};
};

subtest 'what the helper is asked for, and what devices get' => sub {
    my $p = fresh();
    $C4::Context::PREFS{staffClientBaseURL} = 'https://Staff.Example.org';
    my %s = ( subnet => '10.66.0.0/16', vpn_dns => 1, client_dns => '9.9.9.9', client_allowed_ips => '192.168.10.0/24', staff_url => '' );
    my %r = $p->access_request( \%s );
    is $r{staff_host}, 'staff.example.org', "from Koha's staffClientBaseURL";
    is_deeply $r{staff_ports}, [ 80, 443 ];
    ok $r{vpn_dns} && $r{staff_tls};
    is_deeply $r{upstream_dns}, ['9.9.9.9'];
    is_deeply $r{extra_networks}, ['192.168.10.0/24'];
    is $p->device_dns( \%s ), '10.66.0.1', "devices use the VPN's DNS";
    is $p->device_dns( { %s, vpn_dns => 0 } ), '9.9.9.9';
    %r = $p->access_request( { %s, staff_url => 'http://intra.example.org:8080' } );
    is_deeply $r{staff_ports}, [8080], 'the TunnelPlus setting wins';
    $C4::Context::PREFS{staffClientBaseURL} = '';
    is $p->device_dns( \%s ), '9.9.9.9', 'no staff name known: no VPN DNS';
};

subtest 'Koha settings from the TunnelPlus page' => sub {
    my $p = fresh();
    $C4::Context::PREFS{SessionRestrictionByIP} = 0;
    $p->store_data( { session_restriction_by_ip => 1 } );
    $p->apply_lockdown;
    is $C4::Context::PREFS{SessionRestrictionByIP}, 1, 'switched on from the plugin';
    ok $p->_ledger->{'pref:SessionRestrictionByIP'}, 'original remembered';
    $p->restore_koha_changes;
    is $C4::Context::PREFS{SessionRestrictionByIP}, 0, 'put back on disable';

    $p->store_data( { force_library_selection => 0 } );
    @TestPlugin::LOCKED = ('CPL');
    $p->apply_lockdown;
    is $C4::Context::PREFS{ForceLibrarySelection}, 0, 'library choice at login can be left off';
    is $C4::Context::PREFS{StaffLoginRestrictLibraryByIP}, 1, 'lockdown itself still on';
    $p->store_data( { force_library_selection => 1 } );
    $p->apply_lockdown;
    is $C4::Context::PREFS{ForceLibrarySelection}, 1;
    $p->store_data( { force_library_selection => 0 } );
    $p->apply_lockdown;
    is $C4::Context::PREFS{ForceLibrarySelection}, 0, 'and switched off again';
};

subtest 'Cloudflare' => sub {
    ok Koha::Plugin::Pro::Koha::TunnelPlus::is_cloudflare('198.41.200.10'), 'an address in a Cloudflare range';
    ok Koha::Plugin::Pro::Koha::TunnelPlus::is_cloudflare('2606:4700:3035::ac43:c72b');
    ok !Koha::Plugin::Pro::Koha::TunnelPlus::is_cloudflare('10.66.100.2');
    ok !Koha::Plugin::Pro::Koha::TunnelPlus::is_cloudflare('203.0.113.20');
    my $p = fresh();
    local $ENV{QUERY_STRING} = 'tp_offvpn=CPL';
    local $ENV{REMOTE_ADDR}  = '198.41.200.10';
    my $js = $p->intranet_js( {} );
    like $js, qr/came through Cloudflare's proxy, not the VPN.*VPN on\?.*Quit your browser completely/s;

    my $q = \&Koha::Plugin::Pro::Koha::TunnelPlus::_quit_hint;
    my $win = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
    like $q->($win), qr/Quit Chrome from its menu.*Exit.*leave it running/, 'Chrome on Windows: use Exit, it runs in the background';
    like $q->("$win Edg/131.0.0.0"), qr/Quit Edge from its menu.*Close Microsoft Edge.*leave it running/, 'Edge on Windows';
    like $q->('Mozilla/5.0 (Windows NT 10.0; rv:133.0) Gecko/20100101 Firefox/133.0'), qr/Quit Firefox from its menu/;
    like $q->('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'),
        qr/Quit Chrome completely \(&#8984;Q\)/, 'Chrome on a Mac';
    like $q->('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15'),
        qr/Quit Safari completely/;
    like $q->('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'), qr/Ctrl\+Shift\+Q/;
    like $q->('Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Version/18.1 Mobile/15E148 Safari/604.1'),
        qr/Close Safari completely \(swipe/;
    like $q->(''), qr/Quit your browser completely/;
    unlike $js, qr/tpb-restart\\" hidden/, 'the restart hint shows straight away';
    like $js, qr/tpbFlash/, 'and flashes';
    like $js, qr/prefers-reduced-motion:reduce\)\{[^}]*tpb-restart\{animation:none/, 'but not for people who turned motion off';
    like $js, qr{/IP address/i}, "Koha's own IP-change error reveals it too";
    is $p->retrieve_data('cloudflare_seen_ip'), '198.41.200.10', 'Koha seeing Cloudflare is remembered';

    local $ENV{QUERY_STRING} = '';
    local $ENV{REMOTE_ADDR}  = '203.0.113.9';
    like $p->intranet_js( {} ), qr/tpb-restart\\" hidden/, 'hidden for an ordinary visitor from outside';
    local $ENV{REMOTE_ADDR}  = '10.66.100.2';
    unlike $p->intranet_js( {} ), qr/class=\\"tpb-restart/, 'never on the VPN';

    # Koha seeing Cloudflare's addresses, with and without koha_trusted_proxies covering them
    $C4::Context::PREFS{SessionRestrictionByIP} = 1;
    $C4::Context::CONFIG{koha_trusted_proxies} = '';
    my %c = map { $_->{id} => $_ } $p->koha_checks( { subnet => '10.66.0.0/16' } );
    is $c{koha_cloudflare_ip}{status}, 'warn', 'Cloudflare addresses with SessionRestrictionByIP sign staff out';
    like $c{koha_cloudflare_ip}{detail}, qr/198\.41\.200\.10.*IP address has changed/s;
    like $c{koha_cloudflare_ip}{admin_action}, qr/<koha_trusted_proxies>173\.245\.48\.0\/20 .*131\.0\.72\.0\/22<\/koha_trusted_proxies>/;
    $C4::Context::PREFS{SessionRestrictionByIP} = 0;
    %c = map { $_->{id} => $_ } $p->koha_checks( { subnet => '10.66.0.0/16' } );
    is $c{koha_cloudflare_ip}{status}, 'info';
    $C4::Context::CONFIG{koha_trusted_proxies} = '192.0.2.10 173.245.48.0/20';
    is Koha::Plugin::Pro::Koha::TunnelPlus::cloudflare_trusted(), 0.5;
    %c = map { $_->{id} => $_ } $p->koha_checks( { subnet => '10.66.0.0/16' } );
    like $c{koha_cloudflare_ip}{detail}, qr/only some/;
    $C4::Context::CONFIG{koha_trusted_proxies} = '192.0.2.10 ' . join ' ', @Koha::Plugin::Pro::Koha::TunnelPlus::CLOUDFLARE;
    %c = map { $_->{id} => $_ } $p->koha_checks( { subnet => '10.66.0.0/16' } );
    ok !$c{koha_cloudflare_ip}, 'nothing to say once Koha trusts Cloudflare';
    $C4::Context::CONFIG{koha_trusted_proxies} = '';
};

done_testing;
