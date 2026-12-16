package Koha::Plugin::Pro::Koha::TunnelPlus::Net;

# Pure helpers for addresses, keys and settings. No Koha dependencies, so they can be
# tested without a Koha install: prove -I. -It/lib t/

use Modern::Perl;
use Exporter 'import';

our @EXPORT_OK = qw(
    parse_cidr ip_to_int int_to_ip cidr_contains cidrs_overlap
    server_ip allocate_ip next_free_pool pool_ip_prefix pool_size
    valid_wg_key valid_hostname valid_email split_emails valid_port valid_dns_list
    iface_name validate_settings parse_staff_url
);

# ---------------------------------------------------------------- IPv4

sub ip_to_int {
    my ($ip) = @_;
    return undef unless defined $ip && $ip =~ /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
    my @o = ( $1, $2, $3, $4 );
    for (@o) { return undef if $_ > 255 || ( length > 1 && /^0/ ) }
    return ( $o[0] << 24 ) + ( $o[1] << 16 ) + ( $o[2] << 8 ) + $o[3];
}

sub int_to_ip {
    my ($n) = @_;
    return join '.', ( $n >> 24 ) & 255, ( $n >> 16 ) & 255, ( $n >> 8 ) & 255, $n & 255;
}

# "10.66.0.0/24" -> { network => int, prefix => 24, size => 256, first => int, last => int, text => ... }
# The address must be the network address itself: 10.66.0.5/24 is refused, to avoid surprises.
sub parse_cidr {
    my ($cidr) = @_;
    return undef unless defined $cidr && $cidr =~ m{^\s*([\d.]+)/(\d{1,2})\s*$};
    my ( $ip, $prefix ) = ( ip_to_int($1), $2 );
    return undef unless defined $ip && $prefix <= 32;
    my $size = 2**( 32 - $prefix );
    my $mask = $prefix == 0 ? 0 : ( 0xFFFFFFFF << ( 32 - $prefix ) ) & 0xFFFFFFFF;
    return undef if ( $ip & $mask ) != $ip;
    return { network => $ip, prefix => 0 + $prefix, size => $size,
             first => $ip, last => $ip + $size - 1, text => int_to_ip($ip) . "/$prefix" };
}

sub cidr_contains {
    my ( $cidr, $ip ) = @_;
    my $c = ref $cidr ? $cidr : parse_cidr($cidr) or return 0;
    my $n = ip_to_int($ip) // return 0;
    return $n >= $c->{first} && $n <= $c->{last} ? 1 : 0;
}

sub cidrs_overlap {
    my ( $x, $y ) = map { ref $_ ? $_ : parse_cidr($_) } @_;
    return 0 unless $x && $y;
    return $x->{first} <= $y->{last} && $y->{first} <= $x->{last} ? 1 : 0;
}

# Usable host addresses in a pool (no network or broadcast address for /30 and larger).
sub pool_size {
    my ($cidr) = @_;
    my $c = ref $cidr ? $cidr : parse_cidr($cidr) or return 0;
    return $c->{prefix} >= 31 ? $c->{size} : $c->{size} - 2;
}

# The server always takes the first host address of the tunnel subnet.
sub server_ip {
    my ($cidr) = @_;
    my $c = ref $cidr ? $cidr : parse_cidr($cidr) or return undef;
    return undef if $c->{prefix} > 30;
    return int_to_ip( $c->{network} + 1 );
}

# First free host address in $pool, skipping the network and broadcast addresses and anything
# in $used (arrayref or hashref of dotted addresses). Returns undef when the pool is full.
sub allocate_ip {
    my ( $pool, $used ) = @_;
    my $c = ref $pool ? $pool : parse_cidr($pool) or return undef;
    my %taken = ref $used eq 'HASH' ? %$used : map { $_ => 1 } @{ $used // [] };
    my ( $lo, $hi ) = $c->{prefix} >= 31 ? ( $c->{first}, $c->{last} ) : ( $c->{first} + 1, $c->{last} - 1 );
    for my $n ( $lo .. $hi ) {
        my $ip = int_to_ip($n);
        return $ip unless $taken{$ip};
    }
    return undef;
}

# Each participating library gets its own /24 inside the tunnel subnet: 10.66.100.0/24,
# 10.66.101.0/24, ... The server stays in the subnet's first block (10.66.0.1).
# /24 blocks line up with Koha's library "IP" field, which Koha matches as an unescaped regex
# prefix ("10.66.101."), so Koha's own StaffLoginRestrictLibraryByIP can tie a library's staff
# logins to that library's VPN pool. Only third octets from 100 to 254 are used: with a shorter
# octet, "10.66.1." would also match 10.66.10.x to 10.66.19.x, because "." matches any character.
# Returns the first free block, or undef when the subnet is full (155 libraries in a /16).
sub next_free_pool {
    my ( $subnet, $used ) = @_;
    my $c = ref $subnet ? $subnet : parse_cidr($subnet) or return undef;
    return undef if $c->{prefix} > 23;
    my %taken = map { $_ => 1 } @{ $used // [] };
    for my $i ( 1 .. 2**( 24 - $c->{prefix} ) - 1 ) {
        my $net   = $c->{network} + $i * 256;
        my $third = ( $net >> 8 ) & 255;
        next if $third < 100 || $third > 254;
        my $cidr = int_to_ip($net) . '/24';
        return $cidr unless $taken{$cidr};
    }
    return undef;
}

# "10.66.3.0/24" -> "10.66.3." : the value for Koha's library IP field (prefix match).
sub pool_ip_prefix {
    my ($cidr) = @_;
    my $c = parse_cidr($cidr) or return undef;
    return undef unless $c->{prefix} == 24;
    my $ip = int_to_ip( $c->{network} );
    $ip =~ s/0$//;
    return $ip;
}

# ---------------------------------------------------------------- validation

# WireGuard keys are 32 bytes, base64: 43 characters and a trailing "=".
sub valid_wg_key {
    my ($k) = @_;
    return defined $k && $k =~ m{^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$} ? 1 : 0;
}

sub valid_hostname {
    my ($h) = @_;
    return 0 unless defined $h && length $h && length $h <= 253;
    return 1 if defined ip_to_int($h);
    return $h =~ /^(?=.*[a-z])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i ? 1 : 0;
}

sub valid_email {
    my ($e) = @_;
    return defined $e && $e =~ /^[^@\s,;<>"]+@[^@\s,;<>"]+\.[^@\s,;<>".]+$/ ? 1 : 0;
}

sub split_emails {
    my ($s) = @_;
    return [ grep { valid_email($_) } split /[\s,;]+/, ( $s // '' ) ];
}

sub valid_port {
    my ($p) = @_;
    return defined $p && $p =~ /^\d{1,5}$/ && $p >= 1024 && $p <= 65535 ? 1 : 0;
}

sub valid_dns_list {
    my ($s) = @_;
    return 1 unless defined $s && length $s;
    for my $ip ( split /\s*,\s*/, $s ) { return 0 unless defined ip_to_int($ip) }
    return 1;
}

# Linux interface names are at most 15 characters. Short instance names are kept readable
# (tp-library); long ones are shortened with a checksum so two instances never collide.
# Must match iface_name() in helper/tunnelplus-helper.
sub iface_name {
    my ($instance) = @_;
    my $name = "tp-$instance";
    return $name if length $name <= 15;
    my $sum = 0;
    $sum = ( $sum * 31 + ord ) % 1048576 for split //, $instance;
    return sprintf 'tp-%s-%05x', substr( $instance, 0, 6 ), $sum;
}

# The staff interface's address, from the TunnelPlus setting or Koha's staffClientBaseURL.
# Returns { scheme, host, port, tls, ports } or undef. ports are the TCP ports devices may
# reach on the VPN address: the staff port, plus 80 for HTTPS sites (redirects, certificates).
sub parse_staff_url {
    my ($url) = @_;
    return undef unless defined $url;
    $url =~ s/^\s+|\s+$//g;
    return undef unless length $url;
    $url = "https://$url" unless $url =~ m{^[a-z]+://}i;
    return undef unless $url =~ m{^(https?)://([^/:?#]+)(?::(\d{1,5}))?(?:[/?#].*)?$}i;
    my ( $scheme, $host, $port ) = ( lc $1, lc $2, $3 );
    return undef unless valid_hostname($host) && $host =~ /[a-z]/;
    my $tls = $scheme eq 'https' ? 1 : 0;
    $port //= $tls ? 443 : 80;
    return undef unless $port >= 1 && $port <= 65535;
    my %p = ( $port => 1 );
    $p{80} = 1 if $tls;
    return { scheme => $scheme, host => $host, port => 0 + $port, tls => $tls, ports => [ sort { $a <=> $b } keys %p ] };
}

# Checks the server settings from the settings page. Returns a list of error keys (empty = ok).
sub validate_settings {
    my ($s) = @_;
    my @errors;
    push @errors, 'endpoint_host' unless valid_hostname( $s->{endpoint_host} );
    push @errors, 'listen_port'   unless valid_port( $s->{listen_port} );
    my $net = parse_cidr( $s->{subnet} );
    # /16 to /22: room for a /24 per participating library, plus the server's block.
    push @errors, 'subnet' unless $net && $net->{prefix} >= 16 && $net->{prefix} <= 22 && _private($net);
    push @errors, 'client_dns' unless valid_dns_list( $s->{client_dns} );
    push @errors, 'staff_url' if length( $s->{staff_url} // '' ) && !parse_staff_url( $s->{staff_url} );
    if ( length( $s->{client_allowed_ips} // '' ) ) {
        for ( split /\s*,\s*/, $s->{client_allowed_ips} ) {
            push( @errors, 'client_allowed_ips' ), last unless parse_cidr($_);
        }
    }
    push @errors, 'admin_email' unless @{ split_emails( $s->{admin_email} ) };
    for my $n (qw(default_expiry_days max_devices_per_user max_devices_per_library log_retention_days expiry_warning_days)) {
        push @errors, $n if defined $s->{$n} && length $s->{$n} && $s->{$n} !~ /^\d{1,5}$/;
    }
    return @errors;
}

sub _private {
    my ($c) = @_;
    for my $p ( '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10' ) {
        my $r = parse_cidr($p);
        return 1 if $c->{first} >= $r->{first} && $c->{last} <= $r->{last};
    }
    return 0;
}

1;
