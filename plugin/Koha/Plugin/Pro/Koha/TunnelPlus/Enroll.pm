package Koha::Plugin::Pro::Koha::TunnelPlus::Enroll;

# Device enrollment: keys, the client config, and its QR code.
# Keys are made with the wg tool as the Koha user (no root needed). The device's private key
# only ever exists in this request: it goes into the config shown once, and is never stored.

use Modern::Perl;
use Exporter 'import';
use MIME::Base64 qw(encode_base64);
use Koha::Plugin::Pro::Koha::TunnelPlus::Helper;
use Koha::Plugin::Pro::Koha::TunnelPlus::Net qw(valid_wg_key);

our @EXPORT_OK = qw(generate_keys client_config qr_png qr_version_for config_filename);

our @WG = ( '/usr/bin/wg', '/usr/local/bin/wg' );

sub _wg {
    my ( $args, $stdin ) = @_;
    my ($wg) = grep { -x $_ } @WG or die "The wg tool is not installed on this server\n";
    my ( $out, $err, $exit ) = Koha::Plugin::Pro::Koha::TunnelPlus::Helper::_run( [ $wg, @$args ], $stdin // '', 10 );
    die "wg @$args failed: " . ( $err || $exit ) . "\n" unless defined $exit && $exit eq '0';
    $out =~ s/\s+$//;
    return $out;
}

# { private_key, public_key, preshared_key }
sub generate_keys {
    my $private = _wg( ['genkey'] );
    my $public  = _wg( ['pubkey'], "$private\n" );
    my $psk     = _wg( ['genpsk'] );
    for ( $private, $public, $psk ) { die "wg produced an invalid key\n" unless valid_wg_key($_) }
    return { private_key => $private, public_key => $public, preshared_key => $psk };
}

# The config the device imports. Split tunnel by default: only the VPN server (and any extra
# networks from the settings) go through the VPN.
sub client_config {
    my (%a) = @_;
    my @allowed = $a{full_tunnel} ? ('0.0.0.0/0') : ( "$a{server_ip}/32", grep {length} split /\s*,\s*/, ( $a{extra_networks} // '' ) );
    my @l = (
        '[Interface]',
        "PrivateKey = $a{private_key}",
        "Address = $a{ip}/32",
        ( length( $a{dns} // '' ) ? "DNS = $a{dns}" : () ),
        '',
        '[Peer]',
        "PublicKey = $a{server_public_key}",
        ( $a{preshared_key} ? "PresharedKey = $a{preshared_key}" : () ),
        "Endpoint = $a{endpoint_host}:$a{listen_port}",
        'AllowedIPs = ' . join( ', ', @allowed ),
        'PersistentKeepalive = ' . ( $a{keepalive} || 25 ),
    );
    return join( "\n", @l ) . "\n";
}

# Smallest QR version (error correction M, byte mode) that holds $len bytes.
my @CAPACITY_M = ( 0, 14, 26, 42, 62, 84, 106, 122, 152, 180, 213, 251, 287, 331, 362, 412, 450, 504, 560, 624, 666,
                   711, 779, 857, 911, 997, 1059, 1125, 1190, 1264, 1370, 1452, 1538, 1628, 1722, 1809, 1911, 1989, 2099, 2213, 2331 );
sub qr_version_for {
    my ($len) = @_;
    for my $v ( 1 .. 40 ) { return $v if $CAPACITY_M[$v] >= $len }
    return undef;
}

# PNG of the QR code, as a data: URI for an <img>, so it never touches the disk.
sub qr_png {
    my ( $text, $module_size ) = @_;
    require GD;
    require GD::Barcode;
    my $v = qr_version_for( length $text ) or die "The config is too long for a QR code\n";
    local $SIG{__WARN__} = sub { };    # GD::Barcode::QRcode is noisy
    my $png = GD::Barcode->new( 'QRcode', $text, { Ecc => 'M', Version => $v, ModuleSize => $module_size // 5 } )->plot->png;
    return 'data:image/png;base64,' . encode_base64( $png, '' );
}

# A filename WireGuard apps accept as the tunnel name: letters, digits, _=+.- and at most 15.
sub config_filename {
    my ($name) = @_;
    ( my $f = $name // 'koha' ) =~ s/[^A-Za-z0-9_=+.-]+/-/g;
    $f =~ s/^[-.]+|[-.]+$//g;
    $f =~ s/\.{2,}/./g;
    $f = substr( $f || 'koha', 0, 15 );
    return "$f.conf";
}

1;
