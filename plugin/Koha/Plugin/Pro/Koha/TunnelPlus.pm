package Koha::Plugin::Pro::Koha::TunnelPlus;

use Modern::Perl;
use base qw(Koha::Plugins::Base);

use C4::Auth qw(haspermission);
use C4::Context;
use JSON qw(decode_json encode_json);
use Koha::Email;
use Koha::Libraries;
use Koha::Patrons;
use Koha::SMTP::Servers;

use Koha::Plugin::Pro::Koha::TunnelPlus::Helper;
use Koha::Plugin::Pro::Koha::TunnelPlus::Net qw(parse_cidr server_ip split_emails validate_settings iface_name next_free_pool cidr_contains allocate_ip
    parse_staff_url pool_ip_prefix cidrs_overlap);
use Koha::Plugin::Pro::Koha::TunnelPlus::Enroll;
use MIME::Base64 ();
use POSIX ();

our $VERSION = '0.4.1';
# The server helper this plugin expects. It only changes when the helper itself changes, so a
# plugin-only update never asks for the server command to be run again.
our $HELPER_VERSION = '0.3.4';
our @CLOUDFLARE;    # Cloudflare's proxy ranges, filled in further down

our $metadata = {
    name            => 'Koha TunnelPlus',
    author          => 'Koha TunnelPlus contributors',
    date_authored   => '2026-12-15',
    date_updated    => '2026-12-15',
    minimum_version => '24.05.00.000',
    maximum_version => undef,
    version         => $VERSION,
    description     => 'A WireGuard VPN for your staff interface, managed from Koha: enroll devices with a QR code, '
        . 'revoke or expire them, keep each library to its own devices, and see who is connected.',
};

# Settings and their defaults. Server settings are applied by the helper; the rest are plugin-side.
our %DEFAULTS = (
    endpoint_host           => '',
    listen_port             => 51820,
    subnet                  => '10.66.0.0/16',
    participating_libraries => '',      # comma-separated branchcodes; only these get the VPN
    staff_url               => '',      # empty = Koha's staffClientBaseURL
    vpn_dns                 => 1,       # devices use the VPN's DNS, which points the staff name at the VPN address
    force_library_selection => 1,       # with lockdown: Koha's ForceLibrarySelection (pick a library at login)
    session_restriction_by_ip => '',    # Koha's SessionRestrictionByIP, managed here: '' = leave as it is, 1 or 0
    client_dns              => '',      # with vpn_dns: where the VPN's DNS forwards other names; without: devices' DNS
    client_allowed_ips      => '',      # empty = only the VPN server (staff interface), i.e. split tunnel
    keepalive               => 25,
    full_tunnel             => 0,
    upstream_proxy          => '',      # '', bunkerweb, cloudflare or other: a WAF/proxy in front of the server
    upstream_proxy_name     => '',      # who runs it, e.g. the hosting company, for the admin email
    admin_email             => '',
    smtp_server_id          => '',
    default_expiry_days     => 180,
    expiry_warning_days     => 14,
    max_devices_per_user    => 3,
    max_devices_per_library => 50,
    log_retention_days      => 90,
);

sub new {
    my ( $class, $args ) = @_;
    $args->{metadata} = $metadata;
    $args->{metadata}->{class} = $class;
    return $class->SUPER::new($args);
}

# ---------------------------------------------------------------- settings

sub settings {
    my ($self) = @_;
    my %s = %DEFAULTS;
    for my $k ( keys %DEFAULTS ) {
        my $v = $self->retrieve_data($k);
        $s{$k} = $v if defined $v && length $v;
    }
    return \%s;
}

# The Koha instance this plugin runs in (the part before -koha in the Plack/CGI user).
sub instance_name {
    my $user = getpwuid($<) // '';
    return $user =~ /^(.+)-koha$/ ? $1 : $user;
}

# The installer ships inside the .kpz, so Koha has already unpacked it on the server: the
# administrator runs one command and copies nothing. It's run with sh because unzipping
# doesn't always keep the executable bit.
sub install_command {
    my ($self) = @_;
    my $dir = eval { $self->bundle_path } // '/var/lib/koha/' . instance_name() . '/plugins/Koha/Plugin/Pro/Koha/TunnelPlus';
    return sprintf 'sudo sh %s/server/install.sh --instance %s', $dir, instance_name();
}

# After the plugin is deleted its files are gone, but the helper is still installed and can
# remove itself.
sub remove_command {
    my $i = instance_name();
    return qq{echo '{"confirm": "$i"}' | sudo /usr/local/sbin/tunnelplus-helper --instance $i uninstall};
}

sub helper { my ( $self, $cmd, $input ) = @_; return Koha::Plugin::Pro::Koha::TunnelPlus::Helper::call( $cmd, $input ) }

# ---------------------------------------------------------------- permissions
# view:   anyone who can open plugin tools sees the dashboard for their own library.
# manage: also add/revoke devices for their own library (Koha permission tools > plugins tool).
# all:    superlibrarians, and staff with plugins > configure, see and manage every library.

sub access_level {
    my ($self) = @_;
    my $userenv = C4::Context->userenv or return 'none';
    return 'all'    if C4::Context->IsSuperLibrarian || haspermission( $userenv->{id}, { plugins => 'configure' } );
    return 'manage' if haspermission( $userenv->{id}, { plugins => 'tool' } );
    return 'none';
}

sub my_branchcode { my $u = C4::Context->userenv; return $u ? $u->{branch} : undef }

# ---------------------------------------------------------------- dashboard (tool page)

sub tool {
    my ( $self, $args ) = @_;
    my $cgi = $self->{cgi};
    my $op  = $cgi->param('op') // '';
    my %msg;

    if ( $op eq 'cud-add' ) {
        my ( $res, $err ) = $self->add_device(
            name       => scalar $cgi->param('name'),
            owner      => scalar $cgi->param('owner'),
            branchcode => scalar $cgi->param('branchcode'),
            days       => scalar $cgi->param('days'),
        );
        return $self->_enroll_page($res) if $res;
        %msg = ( add_error => $err, form => { map { $_ => scalar $cgi->param($_) } qw(name owner branchcode days) } );
    } elsif ( $op eq 'cud-revoke' ) {
        my $err = $self->revoke_device( scalar $cgi->param('device_id'), scalar $cgi->param('reason') );
        %msg = $err ? ( action_error => $err ) : ( done => 'revoked' );
    } elsif ( $op eq 'cud-reissue' ) {
        my ( $res, $err ) = $self->reissue_device( scalar $cgi->param('device_id') );
        return $self->_enroll_page($res) if $res;
        %msg = ( action_error => $err );
    } elsif ( $op eq 'cud-renew' ) {
        my $err = $self->renew_device( scalar $cgi->param('device_id') );
        %msg = $err ? ( action_error => $err ) : ( done => 'renewed' );
    }

    my $view = $cgi->param('view') // '';
    my $template = $self->get_template( { file => 'tool.tt' } );
    my ( $status, $status_error ) = $self->helper('status');
    my $unlocked   = $self->check_unlock($status);
    my $pull_error = $status ? $self->pull_connections : undef;
    if ( $view eq 'log' ) {
        my $days = $cgi->param('days') // 7;
        $days = 7 unless $days =~ /^\d{1,4}$/;
        $template->param( view => 'log', days => $days, log_branch => scalar $cgi->param('branchcode'),
            connections => $self->connection_log( days => $days, branchcode => scalar $cgi->param('branchcode'), limit => 1000 ) );
    } elsif ( $view eq 'activity' ) {
        $template->param( view => 'activity', activity => $self->activity_log( limit => 300 ) );
    } else {
        $template->param( connections => $self->connection_log( limit => 15 ) );
    }
    my $devices = $self->devices( include_inactive => scalar $cgi->param('all') );
    $self->_merge_live_status( $devices, $status );
    # Devices set up before a settings change (the VPN's DNS, the address, extra networks...)
    # still have the old configuration on them.
    my $fp = $self->client_fingerprint;
    my $outdated = 0;
    for my $d (@$devices) {
        next unless ( $d->{status} // '' ) eq 'active';
        next if ( $d->{issued_fp} // '' ) eq $fp;
        $d->{needs_reissue} = 1;
        $outdated++;
    }
    my $scope = $self->scope_branch;
    $template->param(
        $self->_common_params,
        %msg,
        status         => $status,
        status_error   => $status_error,
        preflight      => $self->_last_preflight,
        access         => $self->access_level,
        my_branchcode  => $self->my_branchcode,
        my_library_participates => $self->is_participating( $self->my_branchcode ),
        participating_count     => scalar( $self->participating_libraries ),
        devices        => $devices,
        show_all       => scalar $cgi->param('all'),
        can_add        => ( $self->retrieve_data('setup_at') && $self->access_level ne 'none' ) ? 1 : 0,
        add_libraries  => [ grep { !$scope || $_->{branchcode} eq $scope } @{ $self->_participating_library_rows } ],
        me             => C4::Context->userenv ? C4::Context->userenv->{id} : '',
        collecting     => $self->{collecting},
        unlocked       => $unlocked,
        outdated       => $outdated,
        locked_count   => scalar( $self->locked_libraries ),
        all_libraries  => $self->_participating_library_rows,
    );
    $self->output_html( $template->output );
}

sub _enroll_page {
    my ( $self, $res ) = @_;
    my $template = $self->get_template( { file => 'enroll.tt' } );
    $template->param( $self->_common_params, %$res );
    $self->output_html( $template->output );
}

# ---------------------------------------------------------------- devices
# Library isolation: staff without "all" access only ever see or change devices of their own
# logged-in library. Every device query and change goes through scope_branch.

sub scope_branch {
    my ($self) = @_;
    return undef if $self->access_level eq 'all';
    return $self->my_branchcode // '__none__';
}

sub devices {
    my ( $self, %o ) = @_;
    my $t     = $self->get_qualified_table_name('devices');
    my $scope = $self->scope_branch;
    my ( @where, @bind );
    if ( defined $scope ) { push @where, 'd.branchcode = ?'; push @bind, $scope }
    push @where, "d.status = 'active'" unless $o{include_inactive};
    my $sql = "SELECT d.*, b.firstname, b.surname, b.userid AS owner_userid, l.branchname FROM $t d "
        . 'LEFT JOIN borrowers b ON b.borrowernumber = d.borrowernumber '
        . 'LEFT JOIN branches l ON l.branchcode = d.branchcode '
        . ( @where ? 'WHERE ' . join( ' AND ', @where ) : '' )
        . " ORDER BY d.status = 'active' DESC, l.branchname, d.name";
    return C4::Context->dbh->selectall_arrayref( $sql, { Slice => {} }, @bind );
}

sub _device {
    my ( $self, $id ) = @_;
    return undef unless defined $id && $id =~ /^\d+$/;
    my $t = $self->get_qualified_table_name('devices');
    my $d = C4::Context->dbh->selectrow_hashref( "SELECT * FROM $t WHERE id = ?", undef, $id ) or return undef;
    my $scope = $self->scope_branch;
    return undef if defined $scope && $d->{branchcode} ne $scope;    # not yours: same as not there
    return $d;
}

sub _participating_library_rows {
    my ($self) = @_;
    my %in = map { $_ => 1 } $self->participating_libraries;
    return [ map { { branchcode => $_->branchcode, branchname => $_->branchname } }
             grep { $in{ $_->branchcode } } Koha::Libraries->search( {}, { order_by => 'branchname' } )->as_list ];
}

# Every active device, as the helper wants them.
sub _peers {
    my ($self) = @_;
    my $t = $self->get_qualified_table_name('devices');
    my $rows = C4::Context->dbh->selectall_arrayref(
        "SELECT id, name, branchcode, public_key, preshared_key, ip FROM $t WHERE status = 'active' ORDER BY id", { Slice => {} } );
    return [ map { { public_key => $_->{public_key}, ip => $_->{ip}, preshared_key => $_->{preshared_key},
                     label => "$_->{branchcode} $_->{name} #$_->{id}" } } @$rows ];
}

# Puts the server's peer list in line with the database. Returns an error hash or undef.
sub sync_peers {
    my ($self) = @_;
    my ( $res, $err ) = $self->helper( 'apply', { peers => $self->_peers } );
    return $err;
}

sub add_device {
    my ( $self, %a ) = @_;
    my $s    = $self->settings;
    my $dbh  = C4::Context->dbh;
    my $t    = $self->get_qualified_table_name('devices');
    my $user = C4::Context->userenv;
    return ( undef, 'The VPN server has not been set up yet.' ) unless $self->retrieve_data('setup_at');
    return ( undef, 'You do not have permission to add devices.' ) if $self->access_level eq 'none';

    my $name = $a{name} // '';
    $name =~ s/^\s+|\s+$//g;
    $name =~ s/[^\w .'()&,-]//g;
    return ( undef, 'Give the device a name, such as "Front desk laptop".' ) unless length $name;
    $name = substr( $name, 0, 80 );

    my $branch = $a{branchcode} || $self->my_branchcode;
    my $scope  = $self->scope_branch;
    return ( undef, 'You can only add devices for your own library.' ) if defined $scope && $branch ne $scope;
    return ( undef, 'That library is not taking part in the VPN.' ) unless $self->is_participating($branch);

    # Owner: a staff member, by username or card number. Default: whoever is adding it.
    my $owner;
    if ( length( $a{owner} // '' ) ) {
        $owner = Koha::Patrons->find( { userid => $a{owner} } ) || Koha::Patrons->find( { cardnumber => $a{owner} } )
            or return ( undef, "No staff member with the username or card number \"$a{owner}\"." );
    } else {
        $owner = $user ? Koha::Patrons->find( $user->{number} ) : undef;
    }
    my $owner_id = $owner ? $owner->borrowernumber : undef;

    if ( my $max = $s->{max_devices_per_user} ) {
        my ($n) = $dbh->selectrow_array( "SELECT COUNT(*) FROM $t WHERE status = 'active' AND borrowernumber = ?", undef, $owner_id );
        return ( undef, "That staff member already has $n active devices, the most allowed." ) if $owner_id && $n >= $max;
    }
    if ( my $max = $s->{max_devices_per_library} ) {
        return ( undef, "This library already has $max active devices, the most allowed." ) if $self->_active_device_count($branch) >= $max;
    }

    my $pool = $self->pools->{$branch} or return ( undef, 'This library has no VPN address block yet. Save the settings page once.' );
    my %used = map { $_ => 1 } @{ $dbh->selectcol_arrayref( "SELECT ip FROM $t WHERE status = 'active'" ) };
    my $ip = allocate_ip( $pool, \%used ) or return ( undef, "This library's 253 VPN addresses are all in use." );

    my $keys = eval { Koha::Plugin::Pro::Koha::TunnelPlus::Enroll::generate_keys() }
        or return ( undef, 'Could not create keys for the device: ' . _short_error($@) );

    my $days = defined $a{days} && $a{days} =~ /^\d{1,4}$/ ? $a{days} : $s->{default_expiry_days};
    $dbh->do(
        "INSERT INTO $t (branchcode, borrowernumber, name, public_key, preshared_key, ip, status, created_by, created_on, expires_on)
         VALUES (?, ?, ?, ?, ?, ?, 'active', ?, NOW(), " . ( $days ? 'DATE_ADD(NOW(), INTERVAL ? DAY)' : 'NULL' ) . ')',
        undef, $branch, $owner_id, $name, $keys->{public_key}, $keys->{preshared_key}, $ip, ( $user ? $user->{number} : undef ),
        ( $days ? $days : () ) );
    my $id = $dbh->last_insert_id( undef, undef, $t, 'id' );

    if ( my $err = $self->sync_peers ) {
        $dbh->do( "DELETE FROM $t WHERE id = ?", undef, $id );    # nothing half-done
        return ( undef, "The VPN server did not accept the device: $err->{message}" );
    }
    $self->_audit( 'device_added', $id, $branch, { name => $name, ip => $ip, owner => $owner_id } );

    return ( $self->_enrollment( $id, $keys, $owner ), undef );
}

sub _server_key {
    my ($self) = @_;
    my $key = $self->retrieve_data('server_public_key');
    unless ($key) {
        my ($st) = $self->helper('status');
        $key = $st ? $st->{public_key} : '';
    }
    return $key;
}

# A short fingerprint of everything that goes into a device's configuration apart from its
# keys and address. A device whose fingerprint differs was set up with older settings.
sub client_fingerprint {
    my ( $self, $s ) = @_;
    $s //= $self->settings;
    require Digest::MD5;
    return substr( Digest::MD5::md5_hex( join "\x1f", map { $_ // '' }
        $self->device_dns($s), $s->{endpoint_host}, $s->{listen_port}, server_ip( $s->{subnet} ),
        $s->{client_allowed_ips}, ( $s->{full_tunnel} ? 1 : 0 ), $s->{keepalive}, $self->_server_key ), 0, 12 );
}

# The configuration, QR code and download for the one-time enrollment page.
sub _enrollment {
    my ( $self, $id, $keys, $owner ) = @_;
    my $s = $self->settings;
    my $d = $self->_device($id);
    $owner //= $d->{borrowernumber} ? Koha::Patrons->find( $d->{borrowernumber} ) : undef;
    my $config = Koha::Plugin::Pro::Koha::TunnelPlus::Enroll::client_config(
        private_key       => $keys->{private_key},
        preshared_key     => $keys->{preshared_key},
        ip                => $d->{ip},
        dns               => $self->device_dns($s),
        server_public_key => $self->_server_key,
        endpoint_host     => $s->{endpoint_host},
        listen_port       => $s->{listen_port},
        server_ip         => server_ip( $s->{subnet} ),
        extra_networks    => $s->{client_allowed_ips},
        full_tunnel       => $s->{full_tunnel},
        keepalive         => $s->{keepalive},
    );
    my $t = $self->get_qualified_table_name('devices');
    C4::Context->dbh->do( "UPDATE $t SET issued_fp = ? WHERE id = ?", undef, $self->client_fingerprint($s), $id );
    my $qr = eval { Koha::Plugin::Pro::Koha::TunnelPlus::Enroll::qr_png($config) };
    return {
        device      => $d,
        owner_name  => $owner ? join( ' ', grep {$_} $owner->firstname, $owner->surname ) : '',
        config      => $config,
        config_b64  => MIME::Base64::encode_base64( $config, '' ),
        filename    => Koha::Plugin::Pro::Koha::TunnelPlus::Enroll::config_filename( $d->{name} ),
        qr          => $qr,
        qr_error    => $qr ? undef : _short_error($@),
    };
}

# New keys and a new configuration for an existing device, keeping its name, owner, address
# and expiry. The private key is never stored, so this is the only way to give a device
# up-to-date settings. Its old configuration stops working at once.
sub reissue_device {
    my ( $self, $id ) = @_;
    return ( undef, 'You do not have permission to manage devices.' ) if $self->access_level eq 'none';
    my $d = $self->_device($id) or return ( undef, 'No such device in your library.' );
    return ( undef, 'Only active devices can be reissued.' ) unless $d->{status} eq 'active';
    my $keys = eval { Koha::Plugin::Pro::Koha::TunnelPlus::Enroll::generate_keys() }
        or return ( undef, 'Could not create keys for the device: ' . _short_error($@) );
    my $dbh = C4::Context->dbh;
    my $t   = $self->get_qualified_table_name('devices');
    $dbh->do( "UPDATE $t SET public_key = ?, preshared_key = ? WHERE id = ?", undef, $keys->{public_key}, $keys->{preshared_key}, $id );
    if ( my $err = $self->sync_peers ) {
        $dbh->do( "UPDATE $t SET public_key = ?, preshared_key = ? WHERE id = ?", undef, $d->{public_key}, $d->{preshared_key}, $id );
        return ( undef, "The VPN server did not accept the new keys: $err->{message}" );
    }
    $self->_audit( 'device_reissued', $id, $d->{branchcode}, { name => $d->{name}, ip => $d->{ip} } );
    my $u = C4::Context->userenv;
    eval { $self->_notify_owner( $d, 'reissued' ) if $d->{borrowernumber} && !( $u && $u->{number} && $u->{number} == $d->{borrowernumber} ) };
    my $res = $self->_enrollment( $id, $keys );
    $res->{reissued} = 1;
    return ( $res, undef );
}

sub revoke_device {
    my ( $self, $id, $reason ) = @_;
    my $d = $self->_device($id) or return 'That device was not found.';
    return 'That device is not active.' unless $d->{status} eq 'active';
    my $t = $self->get_qualified_table_name('devices');
    $reason = substr( ( $reason // '' ) =~ s/[\r\n]+/ /gr, 0, 255 );
    my $u = C4::Context->userenv;
    C4::Context->dbh->do( "UPDATE $t SET status = 'revoked', revoked_on = NOW(), revoked_by = ?, revoke_reason = ? WHERE id = ?",
        undef, ( $u ? $u->{number} : undef ), $reason, $d->{id} );
    my $err = $self->sync_peers;
    $self->_audit( 'device_revoked', $d->{id}, $d->{branchcode}, { reason => $reason, server_error => $err } );
    return $err ? "Revoked in Koha, but the VPN server could not be updated yet: $err->{message}. It will be retried tonight." : undef;
}

sub renew_device {
    my ( $self, $id ) = @_;
    my $d = $self->_device($id) or return 'That device was not found.';
    return 'Only active devices can be renewed.' unless $d->{status} eq 'active';
    my $days = $self->settings->{default_expiry_days} or return 'Devices do not expire, so there is nothing to renew.';
    my $t = $self->get_qualified_table_name('devices');
    C4::Context->dbh->do( "UPDATE $t SET expires_on = DATE_ADD(GREATEST(COALESCE(expires_on, NOW()), NOW()), INTERVAL ? DAY), expiry_warned_on = NULL WHERE id = ?",
        undef, $days, $d->{id} );
    $self->_audit( 'device_renewed', $d->{id}, $d->{branchcode}, { days => $days } );
    return undef;
}

# Nightly: expire devices past their date, then make sure the server matches the database
# (which also retries any change the server missed).
sub expire_devices {
    my ($self) = @_;
    my $t   = $self->get_qualified_table_name('devices');
    my $dbh = C4::Context->dbh;
    my $ids = $dbh->selectcol_arrayref( "SELECT id FROM $t WHERE status = 'active' AND expires_on IS NOT NULL AND expires_on <= NOW()" );
    for my $id (@$ids) {
        $dbh->do( "UPDATE $t SET status = 'expired' WHERE id = ?", undef, $id );
        my $d = $dbh->selectrow_hashref( "SELECT * FROM $t WHERE id = ?", undef, $id );
        $self->_audit( 'device_expired', $id, $d ? $d->{branchcode} : undef, undef );
        eval { $self->_notify_owner( $d, 'expired' ) } if $d;
    }
    my $err = $self->sync_peers;
    return ( scalar @$ids, $err );
}

# ---------------------------------------------------------------- connections and logs

# Fetches sessions from the helper (recorded every minute by its timer) and stores them.
# Finished sessions are acknowledged so the helper can forget them; open ones are kept up to date.
sub pull_connections {
    my ($self) = @_;
    my ( $res, $err ) = $self->helper( 'connections', { ack => 0 + ( $self->retrieve_data('connections_ack') // 0 ) } );
    return $err if $err;
    my $dbh = C4::Context->dbh;
    my $dt  = $self->get_qualified_table_name('devices');
    my $ct  = $self->get_qualified_table_name('connections');
    my %dev = map { $_->{public_key} => $_ } @{ $dbh->selectall_arrayref( "SELECT id, branchcode, public_key FROM $dt", { Slice => {} } ) };
    my $ack = 0;
    for my $row ( ( map { [ $_, 0 ] } @{ $res->{closed} // [] } ), ( map { [ $_, 1 ] } @{ $res->{open} // [] } ) ) {
        my ( $c, $open ) = @$row;
        $ack = $c->{id} if !$open && $c->{id} && $c->{id} > $ack;
        my $d = $dev{ $c->{public_key} } or next;    # a key Koha doesn't know: ignore
        $dbh->do( qq{
            INSERT INTO $ct (device_id, branchcode, endpoint, started_on, last_seen, rx_bytes, tx_bytes, is_open)
            VALUES (?, ?, ?, FROM_UNIXTIME(?), FROM_UNIXTIME(?), ?, ?, ?)
            ON DUPLICATE KEY UPDATE endpoint = VALUES(endpoint), last_seen = VALUES(last_seen),
                rx_bytes = VALUES(rx_bytes), tx_bytes = VALUES(tx_bytes), is_open = VALUES(is_open)
        }, undef, $d->{id}, $d->{branchcode}, substr( $c->{endpoint} // '', 0, 64 ), $c->{started}, $c->{last_seen},
            $c->{rx_bytes} // 0, $c->{tx_bytes} // 0, $open );
    }
    # Sessions that were open last time but the helper no longer lists have ended.
    my @open_keys = map { $dev{ $_->{public_key} } ? $dev{ $_->{public_key} }{id} : () } @{ $res->{open} // [] };
    $dbh->do( "UPDATE $ct SET is_open = 0 WHERE is_open = 1" . ( @open_keys ? ' AND device_id NOT IN (' . join( ',', ('?') x @open_keys ) . ')' : '' ),
        undef, @open_keys );
    $self->store_data( { connections_ack => $ack } ) if $ack;
    $self->{collecting} = $res->{collecting};
    return undef;
}

# Connection log rows, newest first, limited to the caller's library.
sub connection_log {
    my ( $self, %o ) = @_;
    my $ct = $self->get_qualified_table_name('connections');
    my $dt = $self->get_qualified_table_name('devices');
    my ( @where, @bind );
    my $scope = $self->scope_branch;
    if ( defined $scope ) { push @where, 'c.branchcode = ?'; push @bind, $scope }
    elsif ( $o{branchcode} ) { push @where, 'c.branchcode = ?'; push @bind, $o{branchcode} }
    if ( $o{days} ) { push @where, 'c.last_seen >= DATE_SUB(NOW(), INTERVAL ? DAY)'; push @bind, $o{days} }
    my $limit = $o{limit} && $o{limit} =~ /^\d+$/ ? $o{limit} : 50;
    return C4::Context->dbh->selectall_arrayref(
        "SELECT c.*, d.name AS device_name, d.status AS device_status, b.firstname, b.surname, l.branchname,
                TIMESTAMPDIFF(MINUTE, c.started_on, c.last_seen) AS minutes
         FROM $ct c JOIN $dt d ON d.id = c.device_id
         LEFT JOIN borrowers b ON b.borrowernumber = d.borrowernumber
         LEFT JOIN branches l ON l.branchcode = c.branchcode "
        . ( @where ? 'WHERE ' . join( ' AND ', @where ) : '' ) . " ORDER BY c.last_seen DESC LIMIT $limit",
        { Slice => {} }, @bind );
}

# Who did what. Library staff see events for their library's devices; administrators see all.
sub activity_log {
    my ( $self, %o ) = @_;
    my $at = $self->get_qualified_table_name('audit');
    my $dt = $self->get_qualified_table_name('devices');
    my ( @where, @bind );
    my $scope = $self->scope_branch;
    if ( defined $scope ) { push @where, 'a.branchcode = ?'; push @bind, $scope }
    my $limit = $o{limit} && $o{limit} =~ /^\d+$/ ? $o{limit} : 200;
    my $rows = C4::Context->dbh->selectall_arrayref(
        "SELECT a.*, d.name AS device_name, b.firstname, b.surname FROM $at a
         LEFT JOIN $dt d ON d.id = a.device_id LEFT JOIN borrowers b ON b.borrowernumber = a.borrowernumber "
        . ( @where ? 'WHERE ' . join( ' AND ', @where ) : '' ) . " ORDER BY a.id DESC LIMIT $limit",
        { Slice => {} }, @bind );
    for my $r (@$rows) { $r->{summary} = _activity_summary($r) }
    return $rows;
}

sub _activity_summary {
    my ($r) = @_;
    my $d = eval { $r->{details} ? decode_json( $r->{details} ) : {} } || {};
    my $dev = $r->{device_name} ? "\"$r->{device_name}\"" : 'a device';
    my %text = (
        device_added    => "Added $dev" . ( $d->{ip} ? " ($d->{ip})" : '' ),
        device_revoked  => "Revoked $dev" . ( length( $d->{reason} // '' ) ? ": $d->{reason}" : '' ),
        device_reissued => "Gave $dev new keys and up-to-date settings",
        device_renewed  => "Renewed $dev" . ( $d->{days} ? " for $d->{days} days" : '' ),
        device_expired  => "$dev expired",
        expiry_warned   => "Warned the owner that $dev expires soon",
        settings_saved  => 'Changed settings' . ( %$d ? ': ' . join( ', ', sort keys %$d ) : '' ),
        server_setup    => 'Set up the VPN server',
        admin_emailed   => 'Emailed the administrator' . ( $d->{subject} ? ": $d->{subject}" : '' ),
        plugin_disabled => 'Plugin disabled: VPN stopped',
        plugin_enabled  => 'Plugin enabled: VPN started',
        koha_changed    => 'Changed Koha setting ' . ( $d->{what} // '' ),
        koha_restored   => 'Restored Koha setting ' . ( $d->{what} // '' ),
        logs_purged     => 'Removed connection logs older than ' . ( $d->{days} // '?' ) . ' days',
        lockdown_on     => 'Locked staff logins to the VPN',
        lockdown_off    => 'Unlocked staff logins from the VPN',
        lockdown_unlocked => 'Lockdown turned off from the server (unlock command)',
        off_vpn_signed_out => 'Signed out ' . ( $d->{userid} // 'someone' ) . ' for using a locked library from ' . ( $d->{ip} // 'outside the VPN' )
            . ( ( $d->{page} // '' ) =~ /set-library/ ? ' (after Set library)' : '' )
            . ( $d->{page} ? " on $d->{page}" : '' ) . ( $d->{forwarded_for} ? " (X-Forwarded-For: $d->{forwarded_for})" : '' ),
    );
    return $text{ $r->{action} } // $r->{action};
}

sub purge_logs {
    my ($self) = @_;
    my $days = $self->settings->{log_retention_days} || 90;
    my $ct   = $self->get_qualified_table_name('connections');
    my $n    = C4::Context->dbh->do( "DELETE FROM $ct WHERE is_open = 0 AND last_seen < DATE_SUB(NOW(), INTERVAL ? DAY)", undef, $days );
    $self->_audit( 'logs_purged', undef, undef, { days => $days, rows => 0 + ( $n // 0 ) } ) if $n && $n > 0;
    return $n;
}

# Emails owners whose devices expire within the warning period, once per device.
sub warn_expiring {
    my ($self) = @_;
    my $s = $self->settings;
    my $days = $s->{expiry_warning_days} or return 0;
    my $t   = $self->get_qualified_table_name('devices');
    my $dbh = C4::Context->dbh;
    my $rows = $dbh->selectall_arrayref(
        "SELECT * FROM $t WHERE status = 'active' AND expires_on IS NOT NULL AND expiry_warned_on IS NULL
         AND expires_on <= DATE_ADD(NOW(), INTERVAL ? DAY)", { Slice => {} }, $days );
    my $n = 0;
    for my $d (@$rows) {
        my $sent = eval { $self->_notify_owner( $d, 'expiring' ) };
        $dbh->do( "UPDATE $t SET expiry_warned_on = NOW() WHERE id = ?", undef, $d->{id} );
        $self->_audit( 'expiry_warned', $d->{id}, $d->{branchcode}, { emailed => $sent ? 1 : 0 } );
        $n++;
    }
    return $n;
}

# Email to the device's owner. Returns 1 if sent, 0 if the owner has no email address.
sub _notify_owner {
    my ( $self, $d, $what ) = @_;
    return 0 unless $d->{borrowernumber};
    my $owner = Koha::Patrons->find( $d->{borrowernumber} ) or return 0;
    my $to    = $owner->notice_email_address or return 0;
    my $lib   = C4::Context->preference('LibraryName') || 'the library';
    my $date  = substr( $d->{expires_on} // '', 0, 10 );
    my ( $subject, $body ) = $what eq 'reissued'
        ? ( "New VPN setup for \"$d->{name}\"",
            "Hello " . ( $owner->firstname || '' ) . ",\n\nThe VPN setup for your device \"$d->{name}\" at $lib was renewed with up-to-date settings. "
          . "The old setup no longer connects.\n\nThe colleague who did this has a new QR code or file for you: import it in the WireGuard app and remove the old tunnel.\n" )
        : $what eq 'expiring'
        ? ( "Your VPN access for \"$d->{name}\" ends on $date",
            "Hello " . ( $owner->firstname || '' ) . ",\n\nThe VPN access for your device \"$d->{name}\" at $lib ends on $date.\n\n"
          . "To keep using it, ask a colleague who manages TunnelPlus in Koha to press Renew on the device (Tools > TunnelPlus).\n"
          . "If you no longer use this device, you don't need to do anything.\n" )
        : ( "Your VPN access for \"$d->{name}\" has ended",
            "Hello " . ( $owner->firstname || '' ) . ",\n\nThe VPN access for your device \"$d->{name}\" at $lib ended on $date, and it can no longer connect.\n\n"
          . "If you still need it, ask a colleague who manages TunnelPlus in Koha to add the device again.\n" );
    $self->send_email( $to, $subject, $body );
    return 1;
}

# Adds live connection details from the server to each device row, and saves them.
sub _merge_live_status {
    my ( $self, $devices, $status ) = @_;
    return unless $status && $status->{peers};
    my %peer = map { $_->{public_key} => $_ } @{ $status->{peers} };
    my $now  = $status->{checked_at} || time;
    my $t    = $self->get_qualified_table_name('devices');
    for my $d (@$devices) {
        my $p = $peer{ $d->{public_key} } or next;
        $d->{live} = {
            endpoint  => $p->{endpoint},
            handshake => $p->{latest_handshake},
            connected => ( $p->{latest_handshake} && $now - $p->{latest_handshake} < 180 ) ? 1 : 0,
            rx        => $p->{rx_bytes},
            tx        => $p->{tx_bytes},
        };
        if ( $p->{latest_handshake} ) {
            eval { C4::Context->dbh->do( "UPDATE $t SET last_handshake = FROM_UNIXTIME(?), last_endpoint = ?, rx_bytes = ?, tx_bytes = ? WHERE id = ?",
                undef, $p->{latest_handshake}, $p->{endpoint}, $p->{rx_bytes}, $p->{tx_bytes}, $d->{id} ) };
        }
    }
}

# ---------------------------------------------------------------- settings page (configure)

sub configure {
    my ( $self, $args ) = @_;
    my $cgi = $self->{cgi};
    my $op  = $cgi->param('op') // '';

    if ( $op eq 'cud-save' || $op eq 'cud-setup' || $op eq 'cud-preflight' ) {
        my %new;
        for my $k ( keys %DEFAULTS ) {
            my $v = $cgi->param($k);
            $v = '' unless defined $v;
            $v =~ s/^\s+|\s+$//g;
            $new{$k} = $v;
        }
        $new{full_tunnel}   = $cgi->param('full_tunnel') ? 1 : 0;
        $new{vpn_dns}       = $cgi->param('vpn_dns') ? 1 : 0;
        $new{force_library_selection}   = $cgi->param('force_library_selection') ? 1 : 0;
        $new{session_restriction_by_ip} = $cgi->param('session_restriction_by_ip') ? 1 : 0;
        $new{endpoint_host} = lc $new{endpoint_host};
        $new{admin_email}   = join ', ', @{ split_emails( $new{admin_email} ) } if length $new{admin_email};
        $new{smtp_server_id} = '' unless $new{smtp_server_id} =~ /^\d+$/;
        $new{upstream_proxy} = '' unless $new{upstream_proxy} =~ /^(bunkerweb|cloudflare|other)$/;
        $new{upstream_proxy_name} =~ s/[^\w .&,()'-]//g;
        $new{upstream_proxy_name} = substr( $new{upstream_proxy_name}, 0, 80 );

        my %known = map { $_->branchcode => 1 } Koha::Libraries->search->as_list;
        $new{participating_libraries} = join ',', sort grep { $known{$_} } $cgi->multi_param('libraries');

        my @errors = validate_settings( \%new );
        return $self->_configure_page( errors => { map { $_ => 1 } @errors }, form => \%new ) if @errors;

        # The subnet can't be shrunk or moved under existing devices without renumbering them.
        my $old = $self->settings;
        if ( $old->{subnet} ne $new{subnet} && $self->_active_device_count ) {
            return $self->_configure_page( errors => { subnet_in_use => 1 }, form => \%new );
        }

        # A library can only leave the VPN once its devices are revoked.
        my %in = map { $_ => 1 } split /,/, $new{participating_libraries};
        my @leaving_with_devices = grep { !$in{$_} && $self->_active_device_count($_) } $self->participating_libraries;
        if (@leaving_with_devices) {
            return $self->_configure_page( errors => { opt_out_has_devices => join( ', ', @leaving_with_devices ) }, form => \%new );
        }
        # Lockdown can only be switched on for a library once its staff can actually get in
        # over the VPN; switching it off is always allowed. A library that isn't ready yet is
        # simply left unlocked: everything else is still saved, so "Save and set up server" can
        # do the work that makes it ready, and it's locked in the same click if the checks pass.
        my %lock_want = map { $_ => 1 } grep { $in{$_} } $cgi->multi_param('lockdown');
        my %lock_had  = map { $_ => 1 } $self->locked_libraries;
        my $me        = $self->my_branchcode // '';
        my $self_lockout = sub {
            my ($b) = @_;
            return undef unless $b eq $me && !$lock_had{$b};
            my $pool = $self->pools->{$b};
            return undef if $pool && cidr_contains( $pool, $ENV{REMOTE_ADDR} // '' );
            return 'you are signed in at this library from outside its VPN addresses, so you would be signed out straight away. '
                . 'Connect this computer to the VPN first, or sign in at another library to switch it on.';
        };
        my $not_ready = sub {
            my ($b) = @_;
            return () if $lock_had{$b};
            my @why = $self->lockdown_problems( $b, \%new );
            my $me_why = $self_lockout->($b);
            push @why, $me_why if $me_why;
            return @why;
        };

        my $pool_error = $self->_sync_pools( $new{subnet}, [ sort keys %in ], $old->{subnet} ne $new{subnet} );
        return $self->_configure_page( errors => { pools_full => 1 }, form => \%new ) if $pool_error;

        $self->store_data( \%new );
        $self->_audit( 'settings_saved', undef, undef, { map { $_ => $new{$_} } grep { ( $old->{$_} // '' ) ne $new{$_} } keys %new } );
        my %pending = map { my @w = $not_ready->($_); @w ? ( $_ => \@w ) : () } keys %lock_want;
        $self->set_lockdown( [ grep { !$pending{$_} } keys %lock_want ] );
        # Lockdown requests that had to wait, after this request's setup and checks have run.
        my $lockdown_result = sub {
            my %skipped;
            for my $b ( sort keys %pending ) {
                my @why = $not_ready->($b);
                if (@why) { $skipped{$b} = join ' ', @why } else { delete $pending{$b} }
            }
            $self->set_lockdown( [ grep { !$skipped{$_} } keys %lock_want ] ) if keys %pending > keys %skipped;
            return ( lockdown_skipped => [ map {"$_: $skipped{$_}"} sort keys %skipped ] );
        };

        if ( $op eq 'cud-setup' ) {
            my ( $res, $err ) = $self->helper( 'setup', {
                listen_port   => 0 + $new{listen_port},
                subnet        => $new{subnet},
                endpoint_host => $new{endpoint_host},
                $self->access_request( $self->settings ),
            } );
            if ($res) {
                $self->store_data( { server_public_key => $res->{public_key}, setup_at => time } );
                $self->store_data( { vpn_dns_since => time } )
                    if $res->{access} && $res->{access}{vpn_dns} && !$self->retrieve_data('vpn_dns_since');
                $self->sync_peers;    # puts back any enrolled devices after a re-setup
                $self->_audit( 'server_setup', undef, undef, $res );
            }
            my $pf = $self->run_preflight( notify => 1 );
            return $self->_configure_page( saved => 1, setup_result => $res, setup_error => $err, preflight => $pf, $lockdown_result->() );
        }
        if ( $op eq 'cud-preflight' ) {
            my $pf = $self->run_preflight( notify => ( $cgi->param('email_admin') ? 'force' : 0 ) );
            return $self->_configure_page( saved => 1, preflight => $pf, $lockdown_result->() );
        }
        return $self->_configure_page( saved => 1, $lockdown_result->() );
    }

    if ( $op eq 'cud-test-email' ) {
        my $ok = eval { $self->email_admin( 'Koha TunnelPlus test message',
            "This is a test from Koha TunnelPlus on " . C4::Context->preference('LibraryName') . ".\n"
            . "Notices about firewall, router and VPN server changes will come to this address.\n" ); 1 };
        return $self->_configure_page( test_email => $ok ? 'sent' : _short_error($@) );
    }

    return $self->_configure_page;
}

sub _configure_page {
    my ( $self, %vars ) = @_;
    my $template = $self->get_template( { file => 'configure.tt' } );
    my ( $version, $helper_error ) = $self->helper('version');
    my ( $server_access, $unlocked );
    if ($version) {
        my ($st) = $self->helper('status');
        $server_access = $st ? ( $st->{access} || 0 ) : undef;
        $unlocked = $self->check_unlock($st);
    }
    $template->param(
        $self->_common_params,
        %vars,
        form          => $vars{form} // $self->settings,
        helper        => $version,
        helper_error  => $helper_error,
        preflight     => $vars{preflight} // $self->_last_preflight,
        smtp_servers  => [ Koha::SMTP::Servers->search( {}, { order_by => 'name' } )->as_list ],
        smtp_default  => $self->_default_smtp_label,
        active_devices => $self->_active_device_count,
        libraries     => [ Koha::Libraries->search( {}, { order_by => 'branchname' } )->as_list ],
        participating => { map { $_ => 1 } split /,/, ( ( $vars{form} // $self->settings )->{participating_libraries} // '' ) },
        pools         => $self->pools,
        device_counts => $self->_device_counts,
        can_choose_library => $self->staff_who_can_choose_library,
        force_library_selection => C4::Context->preference('ForceLibrarySelection') ? 1 : 0,
        restrict_by_ip          => C4::Context->preference('StaffLoginRestrictLibraryByIP') ? 1 : 0,
        session_restriction_now => C4::Context->preference('SessionRestrictionByIP') ? 1 : 0,
        check_ok      => { map { $_->{id} => ( $_->{status} eq 'ok' ? 1 : 0 ) } @{ ( $vars{preflight} // $self->_last_preflight // {} )->{checks} || [] } },
        locked        => $vars{lockdown_form} // { map { $_ => 1 } $self->locked_libraries },
        lockdown_ready => { map { $_ => [ $self->lockdown_problems($_) ] } $self->participating_libraries },
        stray_library_ips => $self->stray_library_ips,
        staff         => $self->staff_target( $vars{form} // $self->settings ),
        staff_pref_url => C4::Context->preference('staffClientBaseURL') // '',
        unlock_command => $self->unlock_command,
        server_access  => $server_access,
        unlocked       => $unlocked,
        independent_branches    => C4::Context->preference('IndependentBranches') ? 1 : 0,
    );
    $self->output_html( $template->output );
}

sub _common_params {
    my ($self) = @_;
    my $s = $self->settings;
    my $instance = instance_name();
    return (
        version   => $VERSION,
        helper_version_wanted => $HELPER_VERSION,
        settings  => $s,
        setup_done => $self->retrieve_data('setup_at') ? 1 : 0,
        instance  => $instance,
        iface     => iface_name($instance),
        server_ip => server_ip( $s->{subnet} ),
        install_command => $self->install_command,
    );
}

# ---------------------------------------------------------------- preflight and admin email

# Asks the helper what the server, firewall and router need. With notify, emails the admin the
# problems that need a person, but only when they changed since the last email.
sub run_preflight {
    my ( $self, %opts ) = @_;
    my $s = $self->settings;
    my ( $res, $err ) = $self->helper( 'preflight', {
        endpoint_host => $s->{endpoint_host},
        listen_port   => 0 + $s->{listen_port},
        full_tunnel   => $s->{full_tunnel} ? JSON::true : JSON::false,
    } );
    my $pf = $res
        ? { checks => [ @{ $res->{checks} }, $self->_proxy_checks( $s, $res->{handshake_seen} ), $self->_helper_version_checks, $self->koha_checks($s) ],
            checked_at => $res->{checked_at} }
        : { error => $err, checked_at => time };
    $self->store_data( { last_preflight => encode_json($pf) } );

    my @actions = $res ? grep { $_->{status} ne 'ok' && $_->{admin_action} } @{ $pf->{checks} } : ();
    if ( $opts{notify} && ( @actions || $err ) ) {
        my $fingerprint = join '|', map { "$_->{id}:$_->{admin_action}" } @actions;
        $fingerprint ||= "error:$err->{code}";
        if ( $opts{notify} eq 'force' || ( $self->retrieve_data('last_notice') // '' ) ne $fingerprint ) {
            my $ok = eval { $self->email_admin( $self->_actions_subject(@actions), $self->_actions_body( \@actions, $err ) ); 1 };
            $pf->{emailed} = $ok ? 1 : 0;
            $pf->{email_error} = _short_error($@) unless $ok;
            $self->store_data( { last_notice => $fingerprint } ) if $ok;
        }
    }
    return $pf;
}

# A WAF or reverse proxy in front of the server (BunkerWeb, Cloudflare, a hosting company's
# firewall) only carries web traffic. WireGuard is UDP, so it has to go around it. These checks
# can't be verified from inside the server, so they stay as reminders while the setting is on.
sub _proxy_checks {
    my ( $self, $s, $handshake_seen ) = @_;
    my $kind = $s->{upstream_proxy} or return ();
    my $port = $s->{listen_port};
    my $host = $s->{endpoint_host} || 'the VPN address';
    my $who  = $s->{upstream_proxy_name} || ( $kind eq 'bunkerweb' ? 'whoever runs the BunkerWeb WAF' : 'whoever runs the proxy' );
    my $what = { bunkerweb => 'BunkerWeb WAF', cloudflare => 'Cloudflare proxy', other => 'web firewall or proxy' }->{$kind};
    my @checks;
    if ( $kind eq 'cloudflare' ) {
        push @checks, {
            id => 'proxy_dns', status => 'info',
            title  => "$host must not go through the Cloudflare proxy",
            detail => "Cloudflare's proxy (orange cloud) only carries web traffic, so WireGuard devices can't connect through it.",
            admin_action => "In Cloudflare DNS, set the record for $host to \"DNS only\" (grey cloud), pointing at this server's public IP. "
                . "Keep the Koha web names proxied if you like.",
        };
    } elsif ($handshake_seen) {
        push @checks, { id => 'proxy_udp', status => 'ok', admin_action => '',
            title => "UDP port $port gets past the $what (devices have connected)" };
    } else {
        push @checks, {
            id => 'proxy_udp', status => 'info',
            title  => "Make sure the $what in front of this server lets UDP port $port through",
            detail => "A $what only inspects web (HTTP/HTTPS) traffic. WireGuard uses UDP port $port, which it can't carry, "
                . 'so that port has to bypass it and reach this server directly. This is confirmed automatically once the first device connects.',
            admin_action => "If it isn't done yet: ask $who to forward UDP port $port straight to this Koha server, bypassing the $what, "
                . "and make sure $host resolves to the public address where that port arrives. "
                . 'No HTTP rules are needed for the VPN.',
        };
    }
    push @checks, {
        id => 'proxy_staff_path', status => 'ok',
        title  => "Staff on the VPN reach Koha inside the tunnel, not through the $what",
        detail => "Their requests arrive from their VPN address, which is what Koha's library IP check needs. "
            . "Staff who aren't on the VPN, and the OPAC, still go through the $what as before.",
        admin_action => '',
    };
    return @checks;
}

# Koha settings that work against TunnelPlus. Cheap: preferences, koha-conf.xml and a count.
sub koha_checks {
    my ( $self, $s ) = @_;
    $s //= $self->settings;
    my @c;
    my $add = sub { my %c = @_; $c{admin_action} //= ''; push @c, \%c };
    my @locked = $self->locked_libraries;
    my $pref = sub { C4::Context->preference(shift) };

    # The nightly job (expiry, logs, checks) needs Koha's plugins_nightly.pl cron job.
    my $setup = $self->retrieve_data('setup_at') // 0;
    my $last  = $self->retrieve_data('nightly_at');
    if ( $setup && time - $setup > 2 * 86400 && ( !$last || time - $last > 2 * 86400 ) ) {
        $add->( id => 'koha_nightly', status => 'warn', title => "Koha's nightly plugin job hasn't run for two days",
            detail => 'Device expiry, expiry warnings, log clean-up and the nightly checks depend on it.',
            admin_action => 'Make sure the Koha cron runs misc/cronjobs/plugins_nightly.pl every night (the koha-common package does this in /etc/cron.daily/koha-common).' );
    }

    # Behind a WAF or proxy, Koha takes the visitor's address from X-Forwarded-For when the
    # proxy is trusted. Lockdown depends on that address being real.
    my $trusted = C4::Context->config('koha_trusted_proxies') // '';
    my @overlap = grep { cidrs_overlap( ( /\// ? $_ : "$_/32" ), $s->{subnet} ) } grep { parse_cidr( /\// ? $_ : "$_/32" ) } split /[\s,]+/, $trusted;
    if (@overlap) {
        $add->( id => 'koha_trusted_proxies', status => 'fail', title => 'koha_trusted_proxies includes VPN addresses',
            detail => 'Koha would believe any X-Forwarded-For header sent from the VPN: ' . join( ', ', @overlap ),
            admin_action => "Remove the VPN subnet ($s->{subnet}) from koha_trusted_proxies in koha-conf.xml." );
    } elsif ( @locked && length $trusted ) {
        $add->( id => 'koha_trusted_proxies', status => 'info', title => 'Koha trusts a proxy for visitor addresses',
            detail => "koha_trusted_proxies is set ($trusted). Lockdown relies on the address Koha sees.",
            admin_action => 'Make sure the WAF or proxy in front of Koha sets X-Forwarded-For itself (appending or replacing), '
                . 'so a visitor can never pass a VPN address through it.' );
    }
    # A staff name behind Cloudflare's proxy.
    my $t = $self->staff_target($s);
    my @addrs = $t ? eval { require Socket; my ( $err, @res ) = Socket::getaddrinfo( $t->{host}, undef, { family => Socket::AF_INET() } );
        $err ? () : map { ( Socket::getnameinfo( $_->{addr}, Socket::NI_NUMERICHOST() ) )[1] } @res } : ();
    my $proxied = ( grep { is_cloudflare($_) } @addrs ) ? 1 : 0;
    # Browsers keep connections to Cloudflare open and reuse them (HTTP/2 connection sharing),
    # so pages can go around the VPN even with the VPN's DNS in place.
    if ( $proxied && $s->{vpn_dns} ) {
        $add->( id => 'staff_cloudflare', status => 'warn',
            title  => "$t->{host} goes through Cloudflare's proxy",
            detail => 'Browsers keep connections to Cloudflare open and reuse them for this name, so staff who connect to the VPN with their '
                . 'browser already open can still reach Koha through Cloudflare until they quit and reopen the browser. '
                . 'The login page tells them so.',
            admin_action => "Optional: in Cloudflare DNS, set the record for $t->{host} to \"DNS only\" (grey cloud), so browsers never hold "
                . 'a Cloudflare connection for it. The trade-off: libraries that are not locked lose Cloudflare in front of the staff interface. '
                . 'The OPAC can stay proxied.' );
    }
    # Koha seeing Cloudflare's addresses instead of the visitor's: without koha_trusted_proxies
    # covering Cloudflare, every Cloudflare edge server looks like a different visitor.
    my $seen = $self->retrieve_data('cloudflare_seen_at') // 0;
    my $seen_recent = $seen && time - $seen < 14 * 86400;
    my $cf_trust = cloudflare_trusted();
    if ( ( $proxied || $seen_recent ) && $cf_trust < 1 ) {
        my $session_ip = $pref->('SessionRestrictionByIP');
        my $range_list = join ' ', @CLOUDFLARE;
        $add->( id => 'koha_cloudflare_ip', status => $session_ip ? 'warn' : 'info',
            title  => "Koha sees Cloudflare's addresses instead of the staff member's",
            detail => ( $seen_recent ? 'Koha recently saw ' . ( $self->retrieve_data('cloudflare_seen_ip') // 'a Cloudflare address' ) . ' as a visitor\'s address' 
                        : "$t->{host} goes through Cloudflare's proxy" )    # $proxied implies $t
                . ( $cf_trust ? ', and koha_trusted_proxies covers only some of Cloudflare\'s ranges. ' : ', and koha_trusted_proxies does not include Cloudflare. ' )
                . ( $session_ip
                    ? 'With SessionRestrictionByIP on, Koha signs staff out with "IP address has changed" whenever Cloudflare sends a page through a different edge server. '
                    : 'Koha logs and checks the edge server\'s address, not the staff member\'s. ' )
                . 'Staff on the VPN are not affected.',
            admin_action => 'Add Cloudflare\'s ranges to koha_trusted_proxies in /etc/koha/sites/' . instance_name() . '/koha-conf.xml, '
                . 'keeping any address already there (such as a WAF), then restart Plack (sudo koha-plack --restart ' . instance_name() . '): '
                . "<koha_trusted_proxies>$range_list</koha_trusted_proxies>. Cloudflare adds the visitor's real address to X-Forwarded-For, "
                . 'and Koha takes the last address that is not a trusted proxy, so it cannot be faked through Cloudflare. '
                . 'Or set ' . ( $t ? $t->{host} : 'the staff interface\'s name' ) . ' to "DNS only" in Cloudflare.' );
    }
    return @c unless @locked;

    unless ( $pref->('StaffLoginRestrictLibraryByIP') ) {
        $add->( id => 'koha_restrict_ip', status => 'warn', title => 'StaffLoginRestrictLibraryByIP was turned off',
            detail => 'Lockdown is on for ' . join( ', ', @locked ) . ", but Koha isn't checking library IP addresses, so staff can log in without the VPN.",
            admin_action => 'Press Save in the TunnelPlus settings to switch it back on, or switch lockdown off there.' );
    }
    if ( my @stray = @{ $self->stray_library_ips } ) {
        $add->( id => 'koha_stray_ips', status => 'warn', title => 'Other libraries have IP addresses set in Koha',
            detail => 'With StaffLoginRestrictLibraryByIP on, Koha also enforces these: '
                . join( ', ', map {"$_->{branchcode} ($_->{branchip})"} @stray ),
            admin_action => 'Clear the IP field of these libraries in Administration > Libraries unless they are meant to be restricted.' );
    }
    if ( $pref->('IndependentBranches') ) {
        $add->( id => 'koha_independent', status => 'info', admin_action => '',
            title => 'IndependentBranches is on, so the login screen has no library list',
            detail => 'Lockdown still works: staff are logged in at their home library and Koha checks that library\'s VPN addresses.' );
    }
    unless ( $pref->('SessionRestrictionByIP') ) {
        $add->( id => 'koha_session_ip', status => 'info', title => 'SessionRestrictionByIP is off',
            detail => 'TunnelPlus signs out anyone using a locked library from outside the VPN when they open the next page, '
                . 'but with this preference on, Koha also ends a session as soon as its address changes.',
            admin_action => 'Tick "End a session when its address changes" in the TunnelPlus settings (Koha settings section).' );
    }
    if ( $pref->('RESTBasicAuth') || $pref->('RESTOAuth2ClientCredentials') ) {
        $add->( id => 'koha_rest_api', status => 'info', title => "Koha's REST API accepts logins from anywhere",
            detail => 'API clients with a password or client credentials (RESTBasicAuth / RESTOAuth2ClientCredentials) are not covered by library IP checks.',
            admin_action => 'If you use the API, limit it at your firewall or WAF to the addresses that need it.' );
    }
    my $sso = eval { C4::Context->dbh->selectrow_array('SELECT COUNT(*) FROM identity_provider_domains WHERE allow_staff = 1') } // 0;
    if ( $sso || $pref->('casAuthentication') || C4::Context->config('useshibboleth') ) {
        $add->( id => 'koha_sso', status => 'ok', admin_action => '',
            title => 'Single sign-on is covered',
            detail => "Koha doesn't check library IP addresses for single sign-on logins. TunnelPlus signs those sessions out "
                . 'when they use a locked library from outside the VPN.' );
    }
    if ( my $n = scalar @{ $self->staff_who_can_choose_library } ) {
        $add->( id => 'koha_set_library', status => 'info', admin_action => '',
            title => "$n staff can switch library with Set library",
            detail => 'If they switch to a locked library from outside its VPN, TunnelPlus signs them out and emails you. '
                . 'Remove the loggedinlibrary permission from anyone who does not need it.' );
    }
    return @c;
}

sub _last_preflight {
    my ($self) = @_;
    my $raw = $self->retrieve_data('last_preflight') or return undef;
    return eval { decode_json($raw) };
}

sub _actions_subject {
    my ( $self, @actions ) = @_;
    my $lib = C4::Context->preference('LibraryName') || instance_name();
    my $needed = grep { $_->{status} ne 'info' } @actions;
    return $needed
        ? sprintf( 'Koha TunnelPlus: %d change%s needed on the %s VPN server', $needed, $needed == 1 ? '' : 's', $lib )
        : @actions ? "Koha TunnelPlus: please confirm the $lib VPN server setup"
        : "Koha TunnelPlus: the $lib VPN helper needs attention";
}

sub _actions_body {
    my ( $self, $actions, $err ) = @_;
    my $s = $self->settings;
    my $instance = instance_name();
    my $only_reminders = !$err && !grep { $_->{status} ne 'info' } @$actions;
    my @l = (
        'Koha TunnelPlus checked the VPN server for the Koha instance "' . $instance . '" and found',
        ( $only_reminders
            ? ( 'nothing wrong, but a few things it can\'t check from inside the server. Please confirm them.' )
            : ( 'something that needs a person with access to the server, firewall or router.' ) ), '',
        "VPN address: $s->{endpoint_host}, UDP port $s->{listen_port}", '',
    );
    if ($err) {
        push @l, 'The plugin could not reach its server helper:', "  $err->{message}", '';
        push @l, 'To fix this, sign in to the Koha server and run, from the TunnelPlus download:',
            '  ' . $self->install_command, ''
            if $err->{code} =~ /^(not_installed|sudo_denied|not_enabled)$/;
    }
    my @needed    = grep { $_->{status} ne 'info' } @$actions;
    my @reminders = grep { $_->{status} eq 'info' } @$actions;
    my $n = 0;
    for my $group ( [ 'Needs doing:', \@needed ], [ "Please confirm (these can't be checked from inside the server):", \@reminders ] ) {
        my ( $heading, $list ) = @$group;
        next unless @$list;
        push @l, $heading, '';
        for my $x (@$list) {
            $n++;
            push @l, "$n. $x->{title}";
            push @l, "   $x->{detail}" if $x->{detail};
            push @l, "   What to do: $x->{admin_action}", '';
        }
    }
    push @l, 'You can re-run these checks from Koha under Administration > Plugins > Koha TunnelPlus > Configure.',
        "You'll get another email only if what's needed changes.";
    return join "\n", @l;
}

sub email_admin {
    my ( $self, $subject, $body ) = @_;
    my $to = $self->settings->{admin_email} or die "No administrator email is set\n";
    $self->send_email( $to, $subject, $body );
    $self->_audit( 'admin_emailed', undef, undef, { to => $to, subject => $subject } );
    return 1;
}

sub send_email {
    my ( $self, $to, $subject, $body ) = @_;
    my $email = Koha::Email->create( {
        to        => $to,
        from      => C4::Context->preference('KohaAdminEmailAddress'),
        subject   => $subject,
        text_body => $body,
    } );
    $email->send_or_die( { transport => $self->_smtp_server->transport } );
    return 1;
}

# The server picked on the settings page, or Koha's default SMTP server.
sub _smtp_server {
    my ($self) = @_;
    my $id = $self->retrieve_data('smtp_server_id');
    if ( defined $id && length $id ) {
        my $server = Koha::SMTP::Servers->find($id);
        return $server if $server;
    }
    return Koha::SMTP::Servers->get_default;
}

sub _default_smtp_label {
    my $d = Koha::SMTP::Servers->get_default;
    return $d->id ? sprintf( '%s (%s:%s)', $d->name, $d->host, $d->port ) : sprintf( "Koha's built-in default (%s:%s)", $d->host, $d->port );
}

# ---------------------------------------------------------------- nightly jobs

# Run every night by misc/cronjobs/plugins_nightly.pl, in Koha's standard crontab.
# Step 1: health check and admin notice. Expiry, warnings and log purging come with devices.
sub cronjob_nightly {
    my ($self) = @_;
    return unless $self->retrieve_data('setup_at');
    $self->store_data( { nightly_at => time } );
    eval { my ($st) = $self->helper('status'); $self->check_unlock($st); 1 }
        or warn 'TunnelPlus: checking for a server-side unlock failed: ' . _short_error($@) . "\n";
    eval { $self->pull_connections; 1 }  or warn 'TunnelPlus: reading connections failed: ' . _short_error($@) . "\n";
    eval { $self->warn_expiring;    1 }  or warn 'TunnelPlus: expiry warnings failed: ' . _short_error($@) . "\n";
    eval { $self->expire_devices;   1 }  or warn 'TunnelPlus: expiring devices failed: ' . _short_error($@) . "\n";
    eval { $self->purge_logs;       1 }  or warn 'TunnelPlus: purging old logs failed: ' . _short_error($@) . "\n";
    eval { $self->run_preflight( notify => 1 ); 1 } or warn 'TunnelPlus: nightly check failed: ' . _short_error($@) . "\n";
}

# ---------------------------------------------------------------- bookkeeping

sub _active_device_count {
    my ( $self, $branchcode ) = @_;
    my $t = $self->get_qualified_table_name('devices');
    my ($n) = C4::Context->dbh->selectrow_array(
        "SELECT COUNT(*) FROM $t WHERE status = 'active'" . ( $branchcode ? ' AND branchcode = ?' : '' ),
        undef, ( $branchcode ? $branchcode : () ) );
    return $n // 0;
}

sub _device_counts {
    my ($self) = @_;
    my $t = $self->get_qualified_table_name('devices');
    return { map { $_->[0] => $_->[1] } @{ C4::Context->dbh->selectall_arrayref(
        "SELECT branchcode, COUNT(*) FROM $t WHERE status = 'active' GROUP BY branchcode") } };
}

# ---------------------------------------------------------------- participating libraries
# Only libraries an administrator ticks get the VPN. The others are left exactly as they are:
# no pool, no devices, and (in step 4) no login restriction.

sub participating_libraries {
    my ($self) = @_;
    return grep {length} split /,/, ( $self->settings->{participating_libraries} // '' );
}

sub is_participating {
    my ( $self, $branchcode ) = @_;
    return 0 unless $branchcode;
    return scalar grep { $_ eq $branchcode } $self->participating_libraries;
}

# Koha only uses the library picked on the login screen for staff with the "loggedinlibrary"
# permission (and superlibrarians). Everyone else is always logged in at their home library, so
# with lockdown on they can only log in over the VPN. The people listed here can pick a library
# that isn't on the VPN and log in without it, so the settings page shows them.
sub staff_who_can_choose_library {
    my ($self) = @_;
    my @libs = $self->participating_libraries or return [];
    my @out;
    my $staff = Koha::Patrons->search( { branchcode => \@libs, flags => { '>' => 0 } }, { order_by => [ 'branchcode', 'surname' ] } );
    while ( my $p = $staff->next ) {
        next unless $p->userid;
        my $super = $p->is_superlibrarian ? 1 : 0;
        next unless $super || haspermission( $p->userid, { loggedinlibrary => 1 } );
        push @out, { name => join( ' ', grep {$_} $p->firstname, $p->surname ), userid => $p->userid,
                     branchcode => $p->branchcode, superlibrarian => $super };
    }
    return \@out;
}

# branchcode => '10.66.100.0/24'
sub pools {
    my ($self) = @_;
    my $t = $self->get_qualified_table_name('pools');
    return { map { $_->[0] => $_->[1] } @{ C4::Context->dbh->selectall_arrayref("SELECT branchcode, cidr FROM $t") } };
}

# Gives each participating library a /24 and frees the pools of libraries that left.
# With $renumber (the subnet changed, and there are no devices), every pool is reassigned.
# Returns an error key, or undef.
sub _sync_pools {
    my ( $self, $subnet, $libraries, $renumber ) = @_;
    my $dbh = C4::Context->dbh;
    my $t   = $self->get_qualified_table_name('pools');
    $dbh->do("DELETE FROM $t") if $renumber;
    my $pools = $self->pools;
    my %want  = map { $_ => 1 } @$libraries;
    for my $b ( keys %$pools ) {
        next if $want{$b};
        $dbh->do( "DELETE FROM $t WHERE branchcode = ?", undef, $b );
        delete $pools->{$b};
    }
    for my $b (@$libraries) {
        next if $pools->{$b};
        my $cidr = next_free_pool( $subnet, [ values %$pools ] ) or return 'pools_full';
        $dbh->do( "INSERT INTO $t (branchcode, cidr) VALUES (?, ?)", undef, $b, $cidr );
        $pools->{$b} = $cidr;
    }
    return undef;
}

sub _audit {
    my ( $self, $action, $device_id, $branchcode, $details ) = @_;
    my $u = C4::Context->userenv;
    my $t = $self->get_qualified_table_name('audit');
    C4::Context->dbh->do(
        "INSERT INTO $t (borrowernumber, action, device_id, branchcode, details, created_on) VALUES (?, ?, ?, ?, ?, NOW())",
        undef, ( $u ? $u->{number} : undef ), $action, $device_id, $branchcode,
        ( $details ? encode_json($details) : undef ) );
}

sub _short_error {
    my $e = "" . ( shift // 'Unknown error' );
    $e =~ s/\s*Trace begun at .*//s;
    $e =~ s/ at \S+ line \d+\.?\s*$//s;
    return $e;
}

# ---------------------------------------------------------------- install / upgrade / uninstall

sub install {
    my ( $self, $args ) = @_;
    my $dbh = C4::Context->dbh;
    my %t = map { $_ => $self->get_qualified_table_name($_) } qw(devices pools connections audit);
    my $opts = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';

    # One row per enrolled device. The private key is never stored: it's shown once as a QR code.
    $dbh->do(qq{
        CREATE TABLE IF NOT EXISTS $t{devices} (
            id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
            branchcode VARCHAR(10) NOT NULL,
            borrowernumber INT NULL,
            name VARCHAR(80) NOT NULL,
            public_key CHAR(44) NOT NULL UNIQUE,
            preshared_key CHAR(44) NULL,
            issued_fp CHAR(12) NULL,
            ip VARCHAR(15) NOT NULL,
            status ENUM('active','revoked','expired') NOT NULL DEFAULT 'active',
            created_by INT NULL,
            created_on DATETIME NOT NULL,
            expires_on DATETIME NULL,
            revoked_by INT NULL,
            revoked_on DATETIME NULL,
            revoke_reason VARCHAR(255) NULL,
            last_handshake DATETIME NULL,
            last_endpoint VARCHAR(64) NULL,
            rx_bytes BIGINT NOT NULL DEFAULT 0,
            tx_bytes BIGINT NOT NULL DEFAULT 0,
            expiry_warned_on DATETIME NULL,
            KEY branch_status (branchcode, status),
            KEY ip_idx (ip),
            KEY owner (borrowernumber)
        ) $opts
    });
    # Optional per-library address pools inside the tunnel subnet (used by firewall rules later).
    $dbh->do(qq{
        CREATE TABLE IF NOT EXISTS $t{pools} (
            branchcode VARCHAR(10) NOT NULL PRIMARY KEY,
            cidr VARCHAR(18) NOT NULL UNIQUE,
            lockdown TINYINT NOT NULL DEFAULT 0
        ) $opts
    });
    # Connection sessions, built from WireGuard handshakes. Purged after log_retention_days.
    $dbh->do(qq{
        CREATE TABLE IF NOT EXISTS $t{connections} (
            id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
            device_id INT NOT NULL,
            branchcode VARCHAR(10) NOT NULL,
            endpoint VARCHAR(64) NULL,
            started_on DATETIME NOT NULL,
            last_seen DATETIME NOT NULL,
            rx_bytes BIGINT NOT NULL DEFAULT 0,
            tx_bytes BIGINT NOT NULL DEFAULT 0,
            is_open TINYINT NOT NULL DEFAULT 0,
            UNIQUE KEY session (device_id, started_on),
            KEY branch_seen (branchcode, last_seen)
        ) $opts
    });
    # Who did what: settings changes, setup, enroll, revoke, emails sent.
    $dbh->do(qq{
        CREATE TABLE IF NOT EXISTS $t{audit} (
            id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
            borrowernumber INT NULL,
            action VARCHAR(30) NOT NULL,
            device_id INT NULL,
            branchcode VARCHAR(10) NULL,
            details TEXT NULL,
            created_on DATETIME NOT NULL,
            KEY created (created_on)
        ) $opts
    });
    return 1;
}

# Uploading a newer .kpz over the installed plugin calls this, never uninstall: settings,
# devices, logs, the record of Koha settings changed, and the VPN itself are all kept.
# New tables are created if a version adds any. The root helper can't be updated from here
# (that would let the Koha user run new code as root), so when it's older than the plugin the
# settings page and the nightly check ask the administrator to run the same one-line command.
sub upgrade {
    my ( $self, $args ) = @_;
    $self->install($args);    # CREATE TABLE IF NOT EXISTS only: existing data is untouched
    # 0.1.x made device addresses unique for ever; revoked devices must free theirs for reuse.
    eval {
        my $t   = $self->get_qualified_table_name('devices');
        my $dbh = C4::Context->dbh;
        my $idx = $dbh->selectall_arrayref( "SHOW INDEX FROM $t WHERE Key_name = 'ip' AND Non_unique = 0", { Slice => {} } );
        $dbh->do("ALTER TABLE $t DROP INDEX ip, ADD INDEX ip_idx (ip)") if @$idx;
        1;
    } or warn 'TunnelPlus: upgrade of the devices table failed: ' . _short_error($@) . "\n";
    # 0.2.1 records sessions: one row per device and start time, open or finished.
    eval {
        my $t   = $self->get_qualified_table_name('connections');
        my $dbh = C4::Context->dbh;
        my $col = $dbh->selectall_arrayref( "SHOW COLUMNS FROM $t LIKE 'is_open'" );
        $dbh->do("ALTER TABLE $t ADD COLUMN is_open TINYINT NOT NULL DEFAULT 0") unless @$col;
        my $idx = $dbh->selectall_arrayref( "SHOW INDEX FROM $t WHERE Key_name = 'session'" );
        $dbh->do("ALTER TABLE $t ADD UNIQUE KEY session (device_id, started_on)") unless @$idx;
        1;
    } or warn 'TunnelPlus: upgrade of the connections table failed: ' . _short_error($@) . "\n";
    # 0.3.3 remembers which settings each device's configuration was made with.
    eval {
        my $t   = $self->get_qualified_table_name('devices');
        my $dbh = C4::Context->dbh;
        my $col = $dbh->selectall_arrayref("SHOW COLUMNS FROM $t LIKE 'issued_fp'");
        $dbh->do("ALTER TABLE $t ADD COLUMN issued_fp CHAR(12) NULL AFTER preshared_key") unless @$col;
        # Devices enrolled once the VPN's DNS was on already have today's settings.
        if ( my $since = $self->retrieve_data('vpn_dns_since') ) {
            $dbh->do( "UPDATE $t SET issued_fp = ? WHERE issued_fp IS NULL AND created_on >= FROM_UNIXTIME(?)",
                undef, $self->client_fingerprint, $since );
        }
        1;
    } or warn 'TunnelPlus: upgrade of the devices table failed: ' . _short_error($@) . "\n";
    # 0.3.0 can lock a library's staff logins to the VPN.
    eval {
        my $t   = $self->get_qualified_table_name('pools');
        my $dbh = C4::Context->dbh;
        my $col = $dbh->selectall_arrayref("SHOW COLUMNS FROM $t LIKE 'lockdown'");
        $dbh->do("ALTER TABLE $t ADD COLUMN lockdown TINYINT NOT NULL DEFAULT 0") unless @$col;
        1;
    } or warn 'TunnelPlus: upgrade of the pools table failed: ' . _short_error($@) . "\n";
    $self->store_data( { upgraded_at => time } );
    return 1;
}

sub _helper_version_checks {
    my ($self) = @_;
    my ($v) = $self->helper('version');
    return $v ? $self->helper_version_check( $v->{version} ) : ();
}

# A check for the list: the installed helper is older than this plugin.
sub helper_version_check {
    my ( $self, $helper_version ) = @_;
    return () unless defined $helper_version && $helper_version ne $HELPER_VERSION;
    return {
        id => 'helper_version', status => 'warn',
        title  => "The server helper is version $helper_version; this plugin needs $HELPER_VERSION",
        detail => 'The plugin was updated. Everything keeps working, but the helper should be updated to match.',
        admin_action => 'Run once on the server, as before (it keeps all settings and devices): ' . $self->install_command,
    };
}

# ---------------------------------------------------------------- login screen badge
# Koha adds this to the bottom of every staff page, and only while the plugin is enabled, so
# the badge disappears by itself on disable or delete. It only draws anything on the login
# screen, once the VPN server is set up. Visitors coming in over the VPN see a green
# "Connected through Koha TunnelPlus"; everyone else sees that the staff interface is protected.
# No helper call: it costs nothing on page load.

sub intranet_js {
    my ( $self, $args ) = @_;
    return '' unless $self->retrieve_data('setup_at') && $self->participating_libraries;
    $self->_note_cloudflare( $ENV{REMOTE_ADDR} );
    my $u = C4::Context->userenv;
    return $self->session_guard( $u, $args ) if $u && $u->{number};    # badge only before login
    my $ip  = $ENV{REMOTE_ADDR} // '';
    my $on  = cidr_contains( $self->settings->{subnet}, $ip ) ? 1 : 0;
    my ($signed_out) = ( $ENV{QUERY_STRING} // '' ) =~ /(?:^|&)tp_offvpn=([A-Za-z0-9_-]{1,10})(?:&|$)/;
    my $svg = '<svg width="30" height="30" viewBox="0 0 120 120" aria-hidden="true">'
        . '<path d="M10 110 V60 A50 50 0 0 1 110 60 V110" fill="none" stroke="#7d93b2" stroke-width="9" stroke-linecap="round" stroke-dasharray="2 15"/>'
        . '<path d="M27 110 V62 A33 33 0 0 1 93 62 V110" fill="none" stroke="#1d4f8f" stroke-width="10" stroke-linecap="round"/>'
        . '<path d="M43 110 V66 A17 17 0 0 1 77 66 V110" fill="none" stroke="#002f65" stroke-width="10" stroke-linecap="round"/>'
        . '<rect x="56" y="80" width="8" height="26" rx="4" fill="#1f9a55"/><rect x="49" y="89" width="22" height="8" rx="4" fill="#1f9a55"/></svg>';
    my $status = $on
        ? '<span class="tpb-dot"></span>Connected through the VPN'
        : 'Staff access is protected by the library VPN';
    $status .= '<div class="tpb-ip">Koha sees this computer at ' . _html($ip)
        . ( is_cloudflare($ip) ? ", a Cloudflare address: this page came through Cloudflare's proxy, not the VPN" : '' ) . '</div>' if length $ip;
    $status .= '<div class="tpb-warn">You were signed out: ' . _html( $self->_branchname($signed_out) )
        . ' only allows staff access through the VPN. Connect to the VPN and sign in again.</div>' if $signed_out;
    # A browser that was open before the VPN came up keeps using the connections it already
    # has, so it can stay outside the tunnel until it is restarted. Flash a hint whenever the
    # page looks like that: a Cloudflare address, a sign-out by TunnelPlus, or (checked in the
    # browser below) Koha's own "IP address has changed" error.
    my $stale = !$on && ( $signed_out || is_cloudflare($ip) ) ? 1 : 0;
    $status .= '<div class="tpb-restart"' . ( $stale ? '' : ' hidden' ) . '><strong>VPN on?</strong> '
        . _quit_hint( $ENV{HTTP_USER_AGENT} ) . ' It keeps using connections it opened before the VPN started.'
        . '<div class="tpb-hint">Still not working after that? ' . _html( _browser_hint( $ENV{HTTP_USER_AGENT} ) ) . '</div></div>' unless $on;
    my $html = qq{<div id="tunnelplus-badge" class="tpb-} . ( $on ? 'on' : 'off' ) . qq{" role="status">$svg}
        . q{<div><div class="tpb-name">Koha <span style="color:#1667c9">Tunnel</span><span style="color:#1f9a55">Plus</span></div>}
        . qq{<div class="tpb-status">$status</div></div></div>};
    my $css = '#tunnelplus-badge{display:flex;align-items:center;gap:10px;margin:16px auto 0;padding:10px 14px;'
        . 'max-width:320px;border-radius:10px;background:#fff;border:1px solid #d6dee8;font-family:inherit}'
        . '#tunnelplus-badge.tpb-on{border-color:#1f9a55;box-shadow:0 0 0 3px rgba(31,154,85,.12)}'
        . '#tunnelplus-badge .tpb-name{font-weight:700;color:#002f65;font-size:15px;line-height:1.2}'
        . '#tunnelplus-badge .tpb-status{font-size:12px;color:#4a5a70}'
        . '#tunnelplus-badge.tpb-on .tpb-status{color:#1f7a45;font-weight:600}'
        . '#tunnelplus-badge .tpb-warn{margin-top:4px;color:#a33a1f;font-weight:600}'
        . '#tunnelplus-badge .tpb-ip{margin-top:2px;font-size:11px;color:#6b7a90}'
        . '#tunnelplus-badge .tpb-restart{margin-top:6px;padding:6px 8px;border-radius:6px;background:#fff4d6;border:1px solid #e0a100;'
        . 'color:#5c3d00;font-size:12px;animation:tpbFlash 1.2s ease-in-out 4}'
        . '#tunnelplus-badge .tpb-restart[hidden]{display:none}'
        . '#tunnelplus-badge .tpb-hint{margin-top:3px;font-size:11px;color:#6b5a30}'
        . '@keyframes tpbFlash{0%,100%{background:#fff4d6;box-shadow:0 0 0 0 rgba(224,161,0,0)}50%{background:#ffe08a;box-shadow:0 0 0 4px rgba(224,161,0,.35)}}'
        . '#tunnelplus-badge svg{flex:0 0 30px}'
        . '#tunnelplus-badge .tpb-dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#1f9a55;margin-right:5px;'
        . 'animation:tpbPulse 2s ease-in-out infinite}'
        . '@keyframes tpbPulse{0%,100%{opacity:1}50%{opacity:.35}}'
        . '@media (prefers-reduced-motion:reduce){#tunnelplus-badge .tpb-dot,#tunnelplus-badge .tpb-restart{animation:none}}';
    my $j = JSON->new->ascii;
    my $js = '<script>(function(){var f=document.getElementById("loginform");'
        . 'if(!f||document.getElementById("tunnelplus-badge"))return;'
        . 'var s=document.createElement("style");s.textContent=' . $j->encode( [$css] ) . '[0];document.head.appendChild(s);'
        . 'var d=document.createElement("div");d.innerHTML=' . $j->encode( [$html] ) . '[0];'
        . 'f.parentNode.insertBefore(d.firstChild,f.nextSibling);'
        # Koha's own sign-out when a session's address changes ("IP address has changed").
        . 'var e=document.getElementById("login_error"),r=document.querySelector("#tunnelplus-badge .tpb-restart");'
        . 'if(e&&r&&/IP address/i.test(e.textContent))r.hidden=false;})();';
    $js =~ s{</}{<\\/}g;    # nothing inside may close the script tag early
    return "$js</script>";
}

# ---------------------------------------------------------------- staff interface through the tunnel
# Devices reach the staff interface on the VPN address. The VPN's own DNS answers the staff
# interface's name with that address, so staff use the same link as always and Koha sees
# their VPN address. That is what lets a library's logins be locked to the VPN.

sub staff_target {
    my ( $self, $s ) = @_;
    $s //= $self->settings;
    my $url = length( $s->{staff_url} // '' ) ? $s->{staff_url} : C4::Context->preference('staffClientBaseURL');
    return parse_staff_url($url);
}

# The part of the helper's setup request that covers staff access, DNS and the firewall.
sub access_request {
    my ( $self, $s ) = @_;
    my $t = $self->staff_target($s);
    return (
        staff_host     => $t ? $t->{host} : undef,
        staff_ports    => $t ? $t->{ports} : [ 80, 443 ],
        staff_tls      => ( !$t || $t->{tls} ) ? JSON::true : JSON::false,
        vpn_dns        => ( $s->{vpn_dns} && $t ) ? JSON::true : JSON::false,
        upstream_dns   => [ grep {length} split /\s*,\s*/, ( $s->{client_dns} // '' ) ],
        extra_networks => [ grep {length} split /\s*,\s*/, ( $s->{client_allowed_ips} // '' ) ],
        full_tunnel    => $s->{full_tunnel} ? JSON::true : JSON::false,
    );
}

# The DNS server written into new devices' configurations.
sub device_dns {
    my ( $self, $s ) = @_;
    $s //= $self->settings;
    return server_ip( $s->{subnet} ) if $s->{vpn_dns} && $self->staff_target($s);
    return $s->{client_dns};
}

# ---------------------------------------------------------------- lockdown (per library, off by default)
# For a locked library, Koha only accepts staff logins that come from that library's VPN
# addresses. It uses Koha's own features: the StaffLoginRestrictLibraryByIP preference, each
# library's IP field (set to its VPN block, e.g. 10.66.101.), and ForceLibrarySelection for the
# required library list at login. Every change goes through change_koha, so disabling or
# deleting the plugin puts the old values back. A server administrator can always break the
# glass with unlock_command.

sub unlock_command {
    return 'sudo /usr/local/sbin/tunnelplus-helper --instance ' . instance_name() . ' unlock';
}

sub locked_libraries {
    my ($self) = @_;
    my $t = $self->get_qualified_table_name('pools');
    my %in = map { $_ => 1 } $self->participating_libraries;
    my $rows = eval { C4::Context->dbh->selectcol_arrayref("SELECT branchcode FROM $t WHERE lockdown = 1") } || [];
    my @locked = sort grep { $in{$_} } @$rows;
    return @locked;    # a count in scalar context
}

# Why a library can't be locked yet (empty when it can).
sub lockdown_problems {
    my ( $self, $branch, $s ) = @_;
    $s //= $self->settings;
    my @why;
    return ('Set up the VPN server first.') unless $self->retrieve_data('setup_at');
    my $pf = $self->_last_preflight || {};
    my %c  = map { $_->{id} => $_ } @{ $pf->{checks} || [] };
    unless ( $c{staff_reachable} && $c{staff_reachable}{status} eq 'ok' ) {
        push @why, 'The server checks have to show that devices on the VPN can open the staff interface. '
            . 'Press Save and set up server, then Save and run checks.';
    }
    if ( $s->{vpn_dns} && !( $c{vpn_dns} && $c{vpn_dns}{status} eq 'ok' ) ) {
        push @why, "The VPN's DNS check has to pass.";
    }
    push @why, 'Enroll at least one device for this library first, so its staff can still log in.'
        unless $self->_active_device_count($branch);
    return @why;
}

# Stores which libraries are locked and makes Koha match.
sub set_lockdown {
    my ( $self, $branches ) = @_;
    my $t   = $self->get_qualified_table_name('pools');
    my $dbh = C4::Context->dbh;
    my %want = map { $_ => 1 } @$branches;
    my %had  = map { $_ => 1 } $self->locked_libraries;
    for my $b ( keys %{ $self->pools } ) {
        my $on = $want{$b} ? 1 : 0;
        next if $on == ( $had{$b} ? 1 : 0 );
        $dbh->do( "UPDATE $t SET lockdown = ? WHERE branchcode = ?", undef, $on, $b );
        $self->_audit( $on ? 'lockdown_on' : 'lockdown_off', undef, $b );
    }
    return $self->apply_lockdown;
}

sub apply_lockdown {
    my ($self) = @_;
    my @locked = $self->locked_libraries;
    my $pools  = $self->pools;
    my %locked = map { $_ => 1 } @locked;
    my @report;
    my $s      = $self->settings;
    my $force  = @locked && $s->{force_library_selection};
    if (@locked) {
        $self->change_koha( pref => 'StaffLoginRestrictLibraryByIP', 1 );
        $self->change_koha( pref => 'ForceLibrarySelection', 1 ) if $force;
        $self->change_koha( library_ip => $_, pool_ip_prefix( $pools->{$_} ) ) for @locked;
    }
    # Koha preferences managed from the TunnelPlus settings page.
    my $sr = $s->{session_restriction_by_ip} // '';
    $self->change_koha( pref => 'SessionRestrictionByIP', $sr ) if $sr eq '1' || $sr eq '0';
    my $ledger = $self->_ledger;
    for my $id ( sort keys %$ledger ) {
        my $c = $ledger->{$id};
        my $undo = ( $c->{kind} eq 'library_ip' && !$locked{ $c->{key} } )
            || ( !@locked && $c->{kind} eq 'pref' && $c->{key} eq 'StaffLoginRestrictLibraryByIP' )
            || ( !$force  && $c->{kind} eq 'pref' && $c->{key} eq 'ForceLibrarySelection' );
        push @report, $self->restore_koha_change($id) if $undo;
    }
    return @report;
}

# Libraries that aren't locked by TunnelPlus but have something in Koha's library IP field. If
# StaffLoginRestrictLibraryByIP goes on, Koha starts enforcing those too.
sub stray_library_ips {
    my ($self) = @_;
    my $ledger = $self->_ledger;
    my %ours = map { $_->{key} => 1 } grep { $_->{kind} eq 'library_ip' } values %$ledger;
    return [ map { { branchcode => $_->branchcode, branchname => $_->branchname, branchip => $_->branchip } }
        grep { length( $_->branchip // '' ) && !$ours{ $_->branchcode } } Koha::Libraries->search->as_list ];
}

# The server administrator ran the unlock command: lockdown goes off here too, so the plugin
# doesn't switch it back on, and the administrator is told. Returns the unlock time if new.
sub check_unlock {
    my ( $self, $status ) = @_;
    my $at = $status && $status->{unlocked_at} or return undef;
    return undef if $at <= ( $self->retrieve_data('unlock_seen') // 0 );
    my @locked = $self->locked_libraries;
    $self->store_data( { unlock_seen => $at } );
    my $t = $self->get_qualified_table_name('pools');
    C4::Context->dbh->do("UPDATE $t SET lockdown = 0");
    my @report = $self->apply_lockdown;
    $self->_audit( 'lockdown_unlocked', undef, undef, { libraries => \@locked, at => $at } );
    eval {
        $self->email_admin( 'Koha TunnelPlus: staff login lockdown was turned off from the server',
            "Someone ran the unlock command on the server, so staff can log in without the VPN again.\n"
            . ( @locked ? 'Lockdown is now off for: ' . join( ', ', @locked ) . "\n" : '' )
            . ( @report ? "Koha settings put back:\n" . join( '', map {"  - $_\n"} @report ) : '' )
            . "\nOnce the VPN works again, switch lockdown back on in the TunnelPlus settings.\n" );
    };
    return $at;
}

# ---------------------------------------------------------------- session guard
# Koha checks a library's IP field only on its login form. Three other ways into a locked
# library skip that check:
#   * "Set library" (circ/set-library.pl), for staff with the loggedinlibrary permission and
#     superlibrarians: log in at an unlocked library, then switch to a locked one;
#   * single sign-on through Koha's identity providers (OIDC/OAuth, e.g. Google), whose
#     sessions start at the patron's home library without an IP check;
#   * the svc/authentication login used by scripts.
# Koha runs this hook while building every staff page, so it closes all three: a session that
# sits at a locked library but doesn't come from that library's VPN addresses is ended, the
# person is sent to the login page with an explanation, and it's logged and emailed. Koha only
# runs hooks of enabled plugins, so disabling or deleting TunnelPlus removes this with nothing
# left behind. On the Set library page, locked libraries the visitor can't use are greyed out.

sub session_guard {
    my ( $self, $u, $args ) = @_;
    return '' unless C4::Context->preference('StaffLoginRestrictLibraryByIP');
    my @locked = $self->locked_libraries or return '';
    my $pools  = $self->pools;
    my $ip     = $ENV{REMOTE_ADDR} // '';
    my @blocked = grep { !cidr_contains( $pools->{$_}, $ip ) } @locked;
    my %blocked = map { $_ => 1 } @blocked;
    my $branch  = $u->{branch} // '';

    if ( $blocked{$branch} ) {
        $self->_end_session;
        my $xff = $ENV{HTTP_X_FORWARDED_FOR} // '';
        eval { $self->_audit( 'off_vpn_signed_out', undef, $branch,
            { userid => $u->{id}, ip => $ip, page => $args->{page}, ( length $xff ? ( forwarded_for => substr( $xff, 0, 200 ) ) : () ),
              user_agent => substr( $ENV{HTTP_USER_AGENT} // '', 0, 120 ) } ) };
        eval { $self->_notify_off_vpn( $u, $branch, $ip, $args->{page}, $xff ) };
        my $to = '/cgi-bin/koha/mainpage.pl?tp_offvpn=' . ( $branch =~ /^[A-Za-z0-9_-]{1,10}$/ ? $branch : 'x' );
        return '<script>window.location.replace(' . JSON->new->ascii->encode( [$to] ) . '[0]);</script>';
    }
    return '' unless @blocked;
    # Grey out locked libraries in every library switcher on the page (Set library, the header).
    my $list = JSON->new->ascii->encode( \@blocked );
    my $js = '<script>(function(){var b=' . $list . ';'
        . 'document.querySelectorAll(\'form[action*="set-library"] select[name="branch"] option\').forEach(function(o){'
        . 'if(b.indexOf(o.value)>-1){o.disabled=true;o.textContent+=" (VPN only)";}});})();';
    $js =~ s{</}{<\\/}g;
    return "$js</script>";
}

sub _end_session {
    my ($self) = @_;
    my ($sid) = ( $ENV{HTTP_COOKIE} // '' ) =~ /(?:^|;\s*)CGISESSID=([0-9A-Za-z]+)/ or return;
    return unless C4::Auth->can('get_session');
    my $session = C4::Auth::get_session($sid) or return;
    $session->delete;
    $session->flush;
}

# At most one email per person per day.
sub _notify_off_vpn {
    my ( $self, $u, $branch, $ip, $page, $xff ) = @_;
    my $today = POSIX::strftime( '%Y-%m-%d', localtime );
    my $seen  = eval { decode_json( $self->retrieve_data('off_vpn_notices') // '{}' ) } || {};
    $seen = { map { $_ => $seen->{$_} } grep { $seen->{$_} eq $today } keys %$seen };
    my $key = "$u->{id}:$branch";
    return if $seen->{$key};
    $seen->{$key} = $today;
    $self->store_data( { off_vpn_notices => encode_json($seen) } );
    $self->email_admin( "Koha TunnelPlus: $u->{id} was signed out of $branch (not on the VPN)",
        "Staff access to $branch is locked to the VPN, but $u->{id} was using Koha at $branch from $ip, which is not one of its VPN addresses.\n"
        . 'They were signed out. ' . ( ( $page // '' ) =~ /set-library/ ? "They had switched to $branch with Set library.\n"
            : "This happens when someone switches library with Set library, signs in through single sign-on, or keeps using Koha after leaving the VPN.\n" )
        . "Koha saw the address $ip" . ( length( $xff // '' ) ? " (X-Forwarded-For: $xff)" : '' ) . ' on ' . ( $page || 'a staff page' ) . ".\n"
        . "\nNothing needs doing if this was expected. To stop staff switching libraries, remove the loggedinlibrary permission from those who don't need it.\n" );
}

# What to switch off when a browser on the VPN still reaches Koha from outside it. The VPN's
# DNS already signals Apple (Private Relay) and Firefox (automatic DNS over HTTPS); these are
# the settings a person can choose by hand, which no network signal overrides.
# Cloudflare's published proxy ranges (https://www.cloudflare.com/ips-v4/).
@CLOUDFLARE = qw(173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18
    190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14
    172.64.0.0/13 131.0.72.0/22);

sub is_cloudflare {
    my $ip = shift // '';
    return 0 if $ip =~ /:/ ? $ip !~ /^2(?:400:cb00|606:4700|803:f800|405:b500|405:8100|a06:98c0|c0f:f248):/i : 0;
    return 1 if $ip =~ /:/;
    return ( grep { cidr_contains( $_, $ip ) } @CLOUDFLARE ) ? 1 : 0;
}

# Remember (at most once an hour) that Koha saw a Cloudflare address as a visitor's address.
sub _note_cloudflare {
    my ( $self, $ip ) = @_;
    return unless is_cloudflare($ip);
    my $last = $self->retrieve_data('cloudflare_seen_at') // 0;
    $self->store_data( { cloudflare_seen_at => time, cloudflare_seen_ip => $ip } ) if time - $last > 3600;
}

# Whether koha_trusted_proxies covers Cloudflare, so Koha takes the visitor's address from
# the X-Forwarded-For header Cloudflare adds.
sub cloudflare_trusted {
    my $trusted = C4::Context->config('koha_trusted_proxies') // '';
    my @t = grep { parse_cidr($_) } map { /\// ? $_ : "$_/32" } split /[\s,]+/, $trusted;
    my @covered = grep { my $cf = $_; grep { cidrs_overlap( $_, $cf ) } @t } @CLOUDFLARE;
    return @covered == @CLOUDFLARE ? 1 : @covered ? 0.5 : 0;
}

# How to quit this browser completely, named and worded for the browser and system. Chrome and
# Edge on Windows can keep running after their windows close, so closing the window isn't enough.
sub _quit_hint {
    my $ua = shift // '';
    my $name = $ua =~ /Edg(?:e|A|iOS)?\// ? 'Edge' : $ua =~ /(?:Firefox|FxiOS)\// ? 'Firefox' : $ua =~ /(?:Chrome|CriOS)\// ? 'Chrome'
        : $ua =~ /Safari\// ? 'Safari' : '';
    my $b = $name || 'your browser';
    return "Close $b completely (swipe it away in the app switcher) and open it again." if $ua =~ /iPhone|iPad|Android/;
    return "Quit $b completely (&#8984;Q) and open it again." if $ua =~ /Mac OS X/;
    my %win = (
        Edge    => 'Quit Edge from its menu (&#8943; &gt; Close Microsoft Edge) and open it again. Closing the window can leave it running.',
        Chrome  => 'Quit Chrome from its menu (&#8942; &gt; Exit) and open it again. Closing the window can leave it running.',
        Firefox => 'Quit Firefox from its menu (&#8801; &gt; Exit) and open it again.',
    );
    return $win{$name} if $ua =~ /Windows/ && $win{$name};
    return "Quit $b completely and open it again" . ( $name eq 'Chrome' && $ua =~ /Linux|CrOS/ ? ' (Ctrl+Shift+Q).' : '.' );
}

sub _browser_hint {
    my $ua = shift // '';
    return 'In Edge: Settings > Privacy, search, and services > Security > "Use secure DNS": off.' if $ua =~ /Edg\//;
    return 'In Firefox: Settings > Privacy & Security > DNS over HTTPS: off, or Default Protection.' if $ua =~ /Firefox\//;
    return 'In Chrome: Settings > Privacy and security > Security > "Use secure DNS": off, or "With your current service provider".'
        if $ua =~ /(?:Chrome|CriOS)\//;
    return 'On this Mac, iPhone or iPad: turn off iCloud Private Relay, and in Safari set "Hide IP address" to off.'
        if $ua =~ /Safari\// || $ua =~ /Mac OS X|iPhone|iPad/;
    return 'Turn off any "secure DNS", "DNS over HTTPS" or privacy relay setting in the browser.';
}

sub _branchname {
    my ( $self, $code ) = @_;
    my $lib = $code ? Koha::Libraries->find($code) : undef;
    return $lib ? $lib->branchname : 'This library';
}

sub _html {
    my $t = shift // '';
    $t =~ s/&/&amp;/g; $t =~ s/</&lt;/g; $t =~ s/>/&gt;/g; $t =~ s/"/&quot;/g;
    return $t;
}

# ---------------------------------------------------------------- changes to Koha itself
# Every Koha system preference or library IP field the plugin changes goes through here. The
# value from before the first change is recorded, so disable and delete can put it back.
# Restoring leaves a value alone if someone changed it by hand since, and a preference that was
# already on before TunnelPlus stays on (its recorded value is "on", so there's nothing to undo).

sub _ledger {
    my ($self) = @_;
    my $raw = $self->retrieve_data('koha_changes') or return {};
    return eval { decode_json($raw) } || {};
}

sub _save_ledger {
    my ( $self, $ledger ) = @_;
    $self->store_data( { koha_changes => encode_json($ledger) } );
}

sub _current_value {
    my ( $self, $kind, $key ) = @_;
    if ( $kind eq 'pref' ) {
        return C4::Context->preference($key) // '';
    }
    my $lib = Koha::Libraries->find($key) or return undef;
    return $lib->branchip // '';
}

sub _set_value {
    my ( $self, $kind, $key, $value ) = @_;
    if ( $kind eq 'pref' ) {
        C4::Context->set_preference( $key, $value );
        return 1;
    }
    my $lib = Koha::Libraries->find($key) or return 0;
    $lib->branchip( length $value ? $value : undef )->store;
    return 1;
}

# change_koha('pref', 'StaffLoginRestrictLibraryByIP', 1) or change_koha('library_ip', 'CPL', '10.66.100.')
sub change_koha {
    my ( $self, $kind, $key, $value ) = @_;
    my $ledger = $self->_ledger;
    my $id     = "$kind:$key";
    my $now    = $self->_current_value( $kind, $key );
    return 0 unless defined $now;
    return 1 if $now eq $value && !$ledger->{$id};    # already so before TunnelPlus: never ours to undo
    $ledger->{$id} //= { kind => $kind, key => $key, original => $now };
    $ledger->{$id}{set} = "$value";
    $self->_set_value( $kind, $key, $value );
    $self->_save_ledger($ledger);
    $self->_audit( 'koha_changed', undef, ( $kind eq 'library_ip' ? $key : undef ), { what => $id, from => $now, to => "$value" } );
    return 1;
}

# Puts back everything recorded. Returns a list of lines for the administrator.
sub restore_koha_changes {
    my ($self) = @_;
    return map { $self->restore_koha_change($_) } sort keys %{ $self->_ledger };
}

# Puts back one recorded change and forgets it. Returns a line for the administrator.
sub restore_koha_change {
    my ( $self, $id ) = @_;
    my $ledger = $self->_ledger;
    my $c = delete $ledger->{$id} or return ();
    my $now  = $self->_current_value( $c->{kind}, $c->{key} );
    my $what = $c->{kind} eq 'pref' ? "System preference $c->{key}" : "IP field of library $c->{key}";
    my $line;
    if ( !defined $now ) {
        $line = "$what: the library no longer exists, nothing to restore";
    } elsif ( $now ne $c->{set} ) {
        $line = "$what: left as \"$now\", because it was changed by hand after TunnelPlus set it";
    } else {
        $self->_set_value( $c->{kind}, $c->{key}, $c->{original} );
        $line = sprintf( '%s: restored to "%s"', $what, $c->{original} );
    }
    $self->_save_ledger($ledger);
    eval { $self->_audit( 'koha_restored', undef, undef, { what => $id, to => $c->{original} } ) };
    return $line;
}

# ---------------------------------------------------------------- disable / enable / delete
# Turning the plugin off must leave the server as if TunnelPlus wasn't there.
#   Disable: the VPN goes down and off boot. Keys, config and devices are kept, so enabling the
#            plugin again brings every device back without re-enrolling.
#   Delete:  everything is removed: the VPN, its keys, the sudo rule, the helper (when no other
#            Koha instance uses it), packages install.sh added, and this plugin's tables.
# Neither one may fail the Koha action: problems are emailed to the administrator instead.

sub disable {
    my ( $self, @args ) = @_;
    my @restored = eval { $self->restore_koha_changes };
    warn 'TunnelPlus: restoring Koha settings failed: ' . _short_error($@) . "\n" if $@;
    if (@restored) {
        eval { $self->email_admin( 'Koha TunnelPlus was disabled: Koha settings restored',
            "The TunnelPlus plugin was disabled. The VPN is stopped, and the Koha settings it had changed were put back:\n"
            . join( '', map {"  - $_\n"} @restored )
            . "\nEnable the plugin again to bring the VPN and these settings back.\n" ) };
    }
    my ( $res, $err ) = $self->helper('stop');
    eval { $self->_audit( 'plugin_disabled', undef, undef, $err ? { helper_error => $err } : $res ) };
    if ($err && $err->{code} ne 'not_installed') {
        eval { $self->email_admin( 'Koha TunnelPlus: the VPN could not be stopped',
            "The TunnelPlus plugin was disabled in Koha, but the VPN server could not be stopped:\n  $err->{message}\n\n"
            . "To stop it by hand, as root:\n  systemctl disable --now wg-quick\@" . iface_name( instance_name() ) . "\n" ) };
    }
    return $self->SUPER::disable(@args);
}

sub enable {
    my ( $self, @args ) = @_;
    my $ret = $self->SUPER::enable(@args);
    my ( $res, $err ) = $self->helper('start');
    # Disabling put Koha's settings back; lockdown comes back with the VPN.
    eval { $self->apply_lockdown; 1 } or warn 'TunnelPlus: re-applying lockdown failed: ' . _short_error($@) . "\n";
    eval { $self->_audit( 'plugin_enabled', undef, undef, $err ? { helper_error => $err } : $res ) };
    return $ret;
}

sub uninstall {
    my ( $self, $args ) = @_;
    my $s        = $self->settings;
    my $instance = instance_name();
    my @restored = eval { $self->restore_koha_changes };
    my $restore_error = $@;
    my ( $res, $err ) = $self->helper( 'uninstall', { confirm => $instance } );

    # Things outside this server that the administrator may have changed for the VPN.
    eval {
        my @l = ( "The Koha TunnelPlus plugin was deleted from the Koha instance \"$instance\".", '' );
        if ($res) {
            push @l, 'Removed from the server:', map( {"  - $_"} @{ $res->{removed} } ), '';
        } elsif ( $err->{code} eq 'not_installed' ) {
            push @l, 'The server helper was not installed, so there was nothing to remove on the server.', '';
        } else {
            push @l, 'The server could not be cleaned up automatically:', "  $err->{message}", '',
                'To finish, sign in to the Koha server and run:',
                '  ' . $self->remove_command, '';
        }
        push @l, 'Koha settings TunnelPlus had changed:', ( @restored ? map( {"  - $_"} @restored ) : ('  - none') ), '';
        push @l, 'Some Koha settings could not be restored: ' . _short_error($restore_error), '' if $restore_error;
        push @l, 'If you made any of these changes for the VPN, you can undo them now:',
            "  - Router or cloud firewall: the forward of UDP port $s->{listen_port} to this server",
            "  - Server firewall: sudo ufw delete allow $s->{listen_port}/udp",
            ( $s->{endpoint_host} && $s->{endpoint_host} !~ /^[\d.]+$/ ? "  - DNS: the record for $s->{endpoint_host}" : () ),
            '  - IP forwarding: /etc/sysctl.d/99-tunnelplus.conf, if you created it for full-tunnel mode';
        $self->email_admin( 'Koha TunnelPlus was removed', join( "\n", @l ) . "\n" ) if $s->{admin_email};
        1;
    } or warn 'TunnelPlus: removal email failed: ' . _short_error($@) . "\n";

    my $dbh = C4::Context->dbh;
    $dbh->do( 'DROP TABLE IF EXISTS ' . $self->get_qualified_table_name($_) ) for qw(connections audit pools devices);
    return 1;
}

1;
