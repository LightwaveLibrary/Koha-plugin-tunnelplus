#!/usr/bin/perl
# Renders the plugin's pages with Template Toolkit, with Koha's includes stubbed out, to catch
# template syntax errors and check the key states show. Skipped when Template isn't installed.
# Run from plugin/: prove -I. -It/lib t/
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use FindBin;
use Cwd qw(abs_path);

eval { require Template; 1 } or plan skip_all => 'Template Toolkit not installed';

my $dir  = abs_path("$FindBin::Bin/../Koha/Plugin/Pro/Koha/TunnelPlus");
my $incs = tempdir( CLEANUP => 1 );
for my $inc (qw(doc-head-open.inc doc-head-close.inc header.inc cat-search.inc csrf-token.inc intranet-bottom.inc)) {
    open my $fh, '>', "$incs/$inc" or die $!;
    print $fh '';
    close $fh;
}
my $tt = Template->new( INCLUDE_PATH => [ $dir, $incs ], ABSOLUTE => 1 ) or die Template->error;

sub render {
    my ( $file, %vars ) = @_;
    my $out = '';
    $tt->process( $file, { PLUGIN_DIR => $dir, CLASS => 'Koha::Plugin::Pro::Koha::TunnelPlus', version => '0.1.0',
                           instance => 'library', %vars }, \$out ) or die $tt->error;
    return $out;
}

my %settings = ( endpoint_host => 'vpn.example.org', listen_port => 51820, subnet => '10.66.0.0/24', admin_email => 'it@example.org' );

subtest 'settings page' => sub {
    my $html = render( 'configure.tt', settings => \%settings, form => \%settings,
        helper_error => { code => 'not_installed', message => 'not installed' },
        install_command => 'sudo ./helper/install.sh --instance library' );
    like $html, qr/Not connected/, 'helper missing is explained';
    like $html, qr{install\.sh --instance library}, 'with the exact command';
    like $html, qr/Administrator email/;
    like $html, qr/value="it\@library\.org"/;

    $html = render( 'configure.tt', settings => \%settings, form => \%settings, helper => { version => '0.1.0', interface => 'tp-library' },
        preflight => { checks => [ { id => 'ufw', status => 'fail', title => 'UFW blocks <port>', admin_action => 'sudo ufw allow 51820/udp' } ] },
        errors => { subnet => 1, opt_out_has_devices => 'CPL' },
        libraries => [ { branchcode => 'CPL', branchname => 'Centerville' }, { branchcode => 'FFL', branchname => 'Fairfield' } ],
        participating => { CPL => 1 }, pools => { CPL => '10.66.100.0/24' }, device_counts => { CPL => 4 } );
    like $html, qr/name="libraries" id="lib_CPL" value="CPL" checked/, 'participating library ticked';
    like $html, qr/name="libraries" id="lib_FFL" value="FFL">/, 'other library not ticked';
    like $html, qr{10\.66\.100\.0/24}, 'pool shown';
    like $html, qr/still have active devices.*CPL/s, 'opt-out refused with devices';
    unlike $html, qr/can pick their library on the login screen/, 'no warning when nobody can choose';

    my $h2 = render( 'configure.tt', settings => \%settings, form => \%settings, helper => { version => '0.1.4' },
        can_choose_library => [ { name => 'Ann Lee', userid => 'alee', branchcode => 'CPL', superlibrarian => 0 } ],
        force_library_selection => 1 );
    like $h2, qr/1 staff member at participating libraries can pick their library/, 'staff who could skip the VPN listed';
    like $h2, qr/Ann Lee \(alee, CPL\)/;
    like $h2, qr/ForceLibrarySelection<\/em> preference is on/;
    like $html, qr/Connected/;
    like $html, qr/sudo ufw allow 51820\/udp/, 'admin action shown';
    like $html, qr/UFW blocks &lt;port&gt;/, 'titles are escaped';
    like $html, qr/Nothing was saved/, 'errors shown';
};

subtest 'dashboard' => sub {
    my $now  = 1_800_000_000;
    my $html = render( 'tool.tt', access => 'all',
        status => { configured => 1, interface_up => 1, interface => 'tp-library', listen_port => 51820, subnet => '10.66.0.0/24',
                    checked_at => $now,
                    peers => [ { public_key => 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=', allowed_ips => '10.66.0.2/32',
                                 endpoint => '<b>x</b>', latest_handshake => $now - 30, rx_bytes => 10, tx_bytes => 20 } ] },
        preflight => { checks => [ { status => 'ok' }, { status => 'info' } ], checked_at => $now } );
    like $html, qr/Running/;
    like $html, qr{<div class="tp-value">1</div>}, 'one connected device';
    like $html, qr/All good/;
    unlike $html, qr{<b>x</b>}, 'endpoint is escaped';

    $html = render( 'tool.tt', access => 'manage', my_library_participates => 0, status => { configured => 1, peers => [] } );
    like $html, qr/Your library isn't using the VPN/, 'non-participating library told';
    $html = render( 'tool.tt', access => 'manage', my_library_participates => 1, status => { configured => 1, peers => [] } );
    unlike $html, qr/Your library isn't using the VPN/;

    $html = render( 'tool.tt', access => 'manage', status_error => { message => 'sudo denied' } );
    like $html, qr/can't be reached/;
    unlike $html, qr/method=configure/, 'no settings link without permission';
};

subtest 'logs' => sub {
    my $rows = [ { device_name => 'Desk', device_status => 'active', firstname => 'Ann', surname => 'Lee', branchname => 'Centerville',
                   endpoint => '198.51.100.23:5', started_on => '2026-12-15 10:00:00', minutes => 75, rx_bytes => 1048576, tx_bytes => 1048576, is_open => 0 },
                 { device_name => 'Phone', device_status => 'active', endpoint => '198.51.100.23:6', started_on => '2026-12-15 12:00:00', minutes => 3, is_open => 1 } ];
    my $html = render( 'tool.tt', access => 'all', status => { configured => 1, peers => [] }, connections => $rows, collecting => 1 );
    like $html, qr/Recent connections/;
    like $html, qr/1 h 15 min/;
    like $html, qr/2\.0 MB/;
    like $html, qr/Connected now/;
    unlike $html, qr/isn't recording connections/;
    like render( 'tool.tt', access => 'all', status => { configured => 1, peers => [] }, collecting => 0 ), qr/isn't recording connections/, 'old helper explained';

    $html = render( 'tool.tt', access => 'all', view => 'log', days => 7, settings => { log_retention_days => 90 }, connections => $rows,
        all_libraries => [ { branchcode => 'CPL', branchname => 'Centerville' } ] );
    like $html, qr/<h2>Access log/;
    unlike $html, qr/Add a device/, 'only the log on the log tab';
    like $html, qr/name="branchcode"/, 'administrators can filter by library';
    like render( 'tool.tt', access => 'manage', view => 'log', connections => [] ), qr/No connections recorded/;
    unlike render( 'tool.tt', access => 'manage', view => 'log', connections => [] ), qr/name="branchcode"/, 'library staff see their own library only';

    $html = render( 'tool.tt', access => 'all', view => 'activity',
        activity => [ { created_on => '2026-12-15 10:00:00', borrowernumber => 1, firstname => 'Ann', summary => 'Revoked "Desk": <lost>' } ] );
    like $html, qr/Revoked &quot;Desk&quot;: &lt;lost&gt;/, 'activity escaped';
};

subtest 'devices' => sub {
    my $now  = 1_800_000_000;
    my $html = render( 'tool.tt', access => 'manage', my_library_participates => 1, can_add => 1,
        add_libraries => [ { branchcode => 'CPL', branchname => 'Centerville' } ], my_branchcode => 'CPL', settings => { default_expiry_days => 180 },
        status => { configured => 1, interface_up => 1, peers => [], checked_at => $now },
        devices => [
            { id => 7, name => q{Ann's "laptop"<x>}, status => 'active', firstname => 'Ann', surname => 'Lee', branchname => 'Centerville',
              ip => '10.66.100.2', expires_on => '2027-06-01 00:00:00', live => { connected => 1, endpoint => '198.51.100.23:5555', handshake => $now - 20 } },
            { id => 8, name => 'Old phone', status => 'revoked', ip => '10.66.100.3', revoke_reason => 'Lost' },
        ] );
    like $html, qr/Add a device/;
    like $html, qr/name="op" value="cud-add"/;
    like $html, qr/Connected <span class="tp-hint">from 198\.51\.100\.23:5555/;
    like $html, qr/data-name="Ann&#39;s &quot;laptop&quot;&lt;x&gt;"|data-name="Ann's &quot;laptop&quot;&lt;x&gt;"/, 'device name escaped for the revoke prompt';
    unlike $html, qr/<x>/, 'no raw HTML from names';
    like $html, qr/value="cud-revoke"/;
    like $html, qr/label-default">revoked/;
    like $html, qr/Lost/;

    my $e = render( 'enroll.tt', device => { name => 'Desk', ip => '10.66.100.2', expires_on => '2027-06-01' }, owner_name => 'Ann Lee',
        qr => 'data:image/png;base64,AAAA', config => "[Interface]\nPrivateKey = secret", config_b64 => 'W0ludGVyZmFjZV0=', filename => 'Desk.conf' );
    like $e, qr/shown only once/;
    like $e, qr{<img src="data:image/png;base64,AAAA"};
    like $e, qr{download="Desk\.conf" href="data:text/plain;base64,W0ludGVyZmFjZV0="};
    like $e, qr/no-referrer/, 'page with a private key does not leak it in referrers';
};

subtest 'staff access and lockdown on the settings page' => sub {
    my %f = ( %settings, vpn_dns => 1 );
    my $html = render( 'configure.tt', settings => \%f, form => \%f, helper => { version => '0.1.0' }, server_ip => '10.66.0.1',
        setup_done => 1, server_access => 0,
        staff => { scheme => 'https', host => 'staff.example.org', port => 443, tls => 1 }, staff_pref_url => 'https://staff.example.org',
        libraries => [ { branchcode => 'CPL', branchname => 'Centerville' }, { branchcode => 'FFL', branchname => 'Fairfield' } ],
        participating => { CPL => 1, FFL => 1 }, locked => { CPL => 1 }, restrict_by_ip => 0,
        lockdown_ready => { FFL => ['Enroll at least one device for this library first.'] },
        unlock_command => 'sudo /usr/local/sbin/tunnelplus-helper --instance library unlock',
        stray_library_ips => [ { branchcode => 'MPL', branchname => 'Midway', branchip => '192.168.1.' } ],
        lockdown_skipped => ['FFL: Enroll at least one device for this library first.'] );
    like $html, qr/press <em>Save and set up server<\/em> so devices can open the staff interface/, 'asks for a re-setup after the update';
    like $html, qr{Devices on the VPN reach <strong>https://staff\.library\.org</strong> at 10\.66\.0\.1}, 'staff address explained';
    like $html, qr/name="vpn_dns" value="1" checked/;
    like $html, qr/name="lockdown" value="CPL" checked/, 'locked library ticked';
    like $html, qr/name="lockdown" value="FFL" disabled>/, 'Locked greyed out until ready';
    like $html, qr/Not available yet: Enroll at least one device/;
    like $html, qr/name="lockdown" value="CPL" checked>/, 'a locked library can always be unlocked';
    like $html, qr/type="hidden" name="session_restriction_by_ip" value="0"/, 'greyed-out setting keeps its value on save';
    like $html, qr/Lockdown was left off for now<\/strong> \(everything else was saved\)/, 'a library that is not ready never blocks saving or setup';
    unlike $html, qr/Nothing was saved/;
    like $html, qr/tunnelplus-helper --instance library unlock/, 'break-glass command shown';
    like $html, qr/StaffLoginRestrictLibraryByIP is off right now/;
    like $html, qr/Midway \(192\.168\.1\.\)/, 'other library IP fields listed';
    like $html, qr/End a session when its address changes/, 'Koha preferences managed on the page';
    like $html, qr/name="force_library_selection" value="1" disabled>/, 'greyed out before the checks pass';
    like $html, qr/Not yet: the checks below must show/, 'not ready until the checks pass';
    $html = render( 'configure.tt', settings => \%f, form => \%f, check_ok => { staff_reachable => 1, vpn_dns => 1 }, locked => { CPL => 1 } );
    like $html, qr/Ready: devices open the staff interface through the VPN/, 'ready once they pass';
    unlike $html, qr/name="session_restriction_by_ip" value="1"[^>]*disabled/, 'and no longer greyed out';
    like $html, qr/<strong>Why:<\/strong>/;
    unlike $html, qr/name="lockdown" value="MPL"/;

    $html = render( 'tool.tt', settings => \%settings, server_ip => '10.66.0.1', unlocked => 1, access => 'all',
        status => { configured => 1, interface_up => 1, peers => [] },
        devices => [ { id => 1, name => 'Old laptop', status => 'active', needs_reissue => 1 } ], outdated => 1 );
    like $html, qr/Lockdown was turned off from the server/;
    like $html, qr/1 device was<\/strong>|1 device was set up with older VPN settings/, 'outdated devices counted';
    like $html, qr/Set up with older settings/;
    like $html, qr/value="cud-reissue"/, 'one-click reissue';
};

done_testing;
