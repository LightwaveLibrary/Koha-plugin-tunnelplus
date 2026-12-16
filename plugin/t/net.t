#!/usr/bin/perl
# Tests for the address, key and settings helpers. Run from plugin/: prove -I. -It/lib t/
use strict;
use warnings;
use Test::More;

use Koha::Plugin::Pro::Koha::TunnelPlus::Net qw(
    parse_cidr ip_to_int int_to_ip cidr_contains cidrs_overlap server_ip allocate_ip next_free_pool pool_ip_prefix pool_size
    valid_wg_key valid_hostname valid_email split_emails valid_port valid_dns_list iface_name validate_settings
);

subtest 'addresses' => sub {
    is int_to_ip( ip_to_int('10.66.0.1') ), '10.66.0.1', 'round trip';
    is ip_to_int('10.66.0.256'), undef, 'octet too large';
    is ip_to_int('10.066.0.1'),  undef, 'no leading zeros';
    my $c = parse_cidr('10.66.0.0/24');
    is $c->{size}, 256;
    is parse_cidr('10.66.0.5/24'), undef, 'host bits set is refused';
    is parse_cidr('10.66.0.0/33'), undef;
    ok cidr_contains( '10.66.0.0/24', '10.66.0.200' );
    ok !cidr_contains( '10.66.0.0/24', '10.66.1.1' );
    ok cidrs_overlap( '10.66.0.0/16', '10.66.5.0/24' );
    ok !cidrs_overlap( '10.66.0.0/24', '10.67.0.0/24' );
    is server_ip('10.66.0.0/24'), '10.66.0.1';
    is pool_size('10.66.0.0/24'), 254;
};

subtest 'allocating device addresses' => sub {
    is allocate_ip( '10.66.0.0/24', ['10.66.0.1'] ), '10.66.0.2', 'skips the server';
    is allocate_ip( '10.66.0.0/24', [ map {"10.66.0.$_"} 1 .. 9 ] ), '10.66.0.10';
    is allocate_ip( '10.66.0.0/30', [ '10.66.0.1', '10.66.0.2' ] ), undef, 'full pool';
    is allocate_ip( '10.66.0.0/24', { '10.66.0.1' => 1, '10.66.0.2' => 1 } ), '10.66.0.3', 'hash of used';
};

subtest 'per-library pools' => sub {
    is next_free_pool( '10.66.0.0/16', [] ), '10.66.100.0/24', 'three-digit blocks only';
    is next_free_pool( '10.66.0.0/16', [ '10.66.100.0/24', '10.66.102.0/24' ] ), '10.66.101.0/24', 'reuses gaps';
    my @all = ( map {"10.66.$_.0/24"} 100 .. 254 );
    is next_free_pool( '10.66.0.0/16', \@all ), undef, '155 libraries fill a /16';
    is next_free_pool( '10.66.0.0/22', [] ), undef, 'no three-digit block in 10.66.0-3';
    is next_free_pool( '10.66.100.0/22', [] ), '10.66.101.0/24', 'smaller subnets work when aligned';
    is next_free_pool( '10.66.0.0/24', [] ), undef, 'too small for pools';
    is pool_ip_prefix('10.66.103.0/24'), '10.66.103.', 'Koha library IP field value';
    # Koha matches the library IP field as a regex prefix: no pool may match another pool's address.
    for my $p (@all) {
        my $re = pool_ip_prefix($p);
        my @hits = grep { my $ip = $_; $ip =~ /^$re/ } map { my $x = $_; $x =~ s{0/24$}{7}; $x } @all;
        is scalar @hits, 1, "$re matches only its own pool" or last;
    }
    ok !cidrs_overlap( next_free_pool( '10.66.0.0/16', [] ), server_ip('10.66.0.0/16') . '/32' ), 'server outside pools';
};

subtest 'keys and names' => sub {
    ok valid_wg_key('yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=');
    ok !valid_wg_key('yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmB='), 'padding bits must be zero';
    ok !valid_wg_key('short=');
    ok valid_hostname('vpn.example.org');
    ok valid_hostname('203.0.113.7');
    ok !valid_hostname('vpn.example.org;id');
    ok !valid_hostname('localhost');
    ok valid_email('it@example.org');
    ok !valid_email('it@library');
    is_deeply split_emails('a@example.com, bad; b@example.net'), [ 'a@example.com', 'b@example.net' ];
    ok valid_port(51820);
    ok !valid_port(53);
    ok valid_dns_list('');
    ok valid_dns_list('1.1.1.1, 10.66.0.1');
    ok !valid_dns_list('dns.google');
    is iface_name('library'), 'tp-library';
    cmp_ok length iface_name('springfield-public-library'), '<=', 15;
    isnt iface_name('springfield-public-library'), iface_name('springfield-county-library');
};

subtest 'settings' => sub {
    my %good = ( endpoint_host => 'vpn.example.org', listen_port => 51820, subnet => '10.66.0.0/16',
                 admin_email => 'it@example.org', client_dns => '', client_allowed_ips => '192.168.10.0/24' );
    is_deeply [ validate_settings( \%good ) ], [], 'good settings pass';
    is_deeply [ validate_settings( { %good, subnet => '8.8.8.0/24' } ) ], ['subnet'], 'public subnet refused';
    is_deeply [ validate_settings( { %good, subnet => '10.0.0.0/8' } ) ], ['subnet'], 'too large';
    is_deeply [ validate_settings( { %good, subnet => '10.66.0.0/24' } ) ], ['subnet'], 'too small for library pools';
    is_deeply [ validate_settings( { %good, admin_email => '' } ) ], ['admin_email'];
    is_deeply [ validate_settings( { %good, client_allowed_ips => '192.168.10.0/24, nope' } ) ], ['client_allowed_ips'];
    is_deeply [ validate_settings( { %good, max_devices_per_user => 'lots' } ) ], ['max_devices_per_user'];
};

subtest 'staff interface address' => sub {
    use Koha::Plugin::Pro::Koha::TunnelPlus::Net qw(parse_staff_url);
    is_deeply parse_staff_url('https://Staff.Example.org/'), { scheme => 'https', host => 'staff.example.org', port => 443, tls => 1, ports => [ 80, 443 ] };
    is_deeply parse_staff_url('http://library-intra.example.org:8080'), { scheme => 'http', host => 'library-intra.example.org', port => 8080, tls => 0, ports => [8080] };
    is parse_staff_url('staff.example.org')->{scheme}, 'https', 'https assumed';
    is parse_staff_url('https://staff.example.org:8443/cgi-bin/koha/mainpage.pl')->{port}, 8443;
    is parse_staff_url($_), undef, "rejected: " . ( $_ // 'undef' ) for undef, '', 'https://10.0.0.5', 'ftp://example.org', 'https://bad_host.example.org', 'https://example.org:99999';
    my %good = ( endpoint_host => 'vpn.example.org', listen_port => 51820, subnet => '10.66.0.0/16', admin_email => 'it\@example.org' );
    is_deeply [ validate_settings( { %good, staff_url => 'https://10.0.0.5' } ) ], ['staff_url'], 'a host name is needed for the VPN DNS';
};

done_testing;
