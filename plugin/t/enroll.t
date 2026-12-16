#!/usr/bin/perl
# Device enrollment: keys, client config and QR code. Run from plugin/: prove -I. -It/lib t/
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use MIME::Base64 qw(decode_base64);
use Koha::Plugin::Pro::Koha::TunnelPlus::Enroll qw(generate_keys client_config qr_png qr_version_for config_filename);
use Koha::Plugin::Pro::Koha::TunnelPlus::Net qw(valid_wg_key);

my %base = (
    private_key => 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=', preshared_key => 'xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=',
    server_public_key => 'HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=', ip => '10.66.100.2', endpoint_host => 'vpn.example.org',
    listen_port => 51820, server_ip => '10.66.0.1',
);

subtest 'client config' => sub {
    my $c = client_config(%base);
    like $c, qr/^\[Interface\]\nPrivateKey = yAnz/;
    like $c, qr{Address = 10\.66\.100\.2/32};
    unlike $c, qr/DNS =/, 'no DNS line unless set';
    like $c, qr/Endpoint = vpn\.example\.org:51820/;
    like $c, qr{AllowedIPs = 10\.66\.0\.1/32\n}, 'split tunnel: only the VPN server';
    like $c, qr/PresharedKey = xTIB/;
    like $c, qr/PersistentKeepalive = 25/;
    like client_config( %base, extra_networks => '192.168.10.0/24, 10.1.0.0/16' ), qr{AllowedIPs = 10\.66\.0\.1/32, 192\.168\.10\.0/24, 10\.1\.0\.0/16};
    like client_config( %base, full_tunnel => 1, dns => '10.66.0.1' ), qr{DNS = 10\.66\.0\.1.*AllowedIPs = 0\.0\.0\.0/0}s;
};

subtest 'file name' => sub {
    is config_filename('Front desk laptop'), 'Front-desk-lapt.conf', 'WireGuard tunnel names are 15 characters at most';
    is config_filename('../../etc'), 'etc.conf';
    is config_filename(''), 'koha.conf';
};

subtest 'QR code' => sub {
    is qr_version_for(338), 14;
    is qr_version_for(5000), undef;
    my $config = client_config( %base, extra_networks => '192.168.10.0/24', dns => '10.66.0.1' );
    my $uri = eval { qr_png($config) };
    plan skip_all => "GD not installed: $@" unless $uri;
    like $uri, qr{^data:image/png;base64,};
    my $zbar = ( grep { -x "$_/zbarimg" } split /:/, $ENV{PATH} )[0];
    skip_all_zbar: {
        skip 'zbarimg not installed', 1 unless $zbar;
        my $dir = tempdir( CLEANUP => 1 );
        open my $fh, '>', "$dir/qr.png" or die;
        binmode $fh;
        print $fh decode_base64( $uri =~ s/^data:image\/png;base64,//r );
        close $fh;
        my $read = `$zbar/zbarimg -q --raw $dir/qr.png 2>/dev/null`;
        $read =~ s/\n\z//;
        is $read, $config, 'the QR code reads back as exactly the config';
    }
};

subtest 'keys come from wg' => sub {
    my $dir = tempdir( CLEANUP => 1 );
    open my $fh, '>', "$dir/wg" or die;
    print $fh <<'SH';
#!/bin/sh
case "$1" in
  genkey) echo "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=" ;;
  pubkey) read k; echo "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=" ;;
  genpsk) echo "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=" ;;
esac
SH
    close $fh;
    chmod 0755, "$dir/wg";
    local @Koha::Plugin::Pro::Koha::TunnelPlus::Enroll::WG = ("$dir/wg");
    my $k = generate_keys();
    ok valid_wg_key( $k->{$_} ), $_ for qw(private_key public_key preshared_key);

    open $fh, '>', "$dir/wg" or die;
    print $fh "#!/bin/sh\necho nonsense\n";
    close $fh;
    ok !eval { generate_keys(); 1 }, 'bad output from wg is refused';
};

done_testing;
