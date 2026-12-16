#!/usr/bin/perl
# Calling the root helper. Under Plack, Koha's STDIN and STDOUT are in-memory handles; the
# first real install failed there with "exit 0" and no answer. Run from plugin/: prove -I. -It/lib t/
use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use Koha::Plugin::Pro::Koha::TunnelPlus::Helper;

my $dir  = tempdir( CLEANUP => 1 );
my $fake = "$dir/fake-helper";
open my $fh, '>', $fake or die $!;
print $fh <<'PL';
#!/usr/bin/perl
local $/; my $in = <STDIN>;
print STDERR "noise on stderr\n";
if ( $ARGV[0] eq 'slow' ) { sleep 5 }
if ( $ARGV[0] eq 'bad' ) { print "not json"; exit 0 }
if ( $ARGV[0] eq 'big' ) { print '{"ok":true,"pad":"' . ( 'x' x 300000 ) . '"}'; exit 0 }
print qq({"ok":true,"got":$in});
PL
close $fh;
chmod 0755, $fake;

sub call_it {
    my ( $arg, %o ) = @_;
    return Koha::Plugin::Pro::Koha::TunnelPlus::Helper::call( 'version', { hello => 'world' },
        helper => $fake, argv => [ $^X, $fake, $arg ], %o );
}

# Do what Plack does to a CGI script.
my ( $in, $out ) = ( '', '' );
close STDIN;  open STDIN,  '<', \$in  or die;
close STDOUT; open STDOUT, '>', \$out or die;

my ( $r, $e ) = call_it('ok');
is $r->{got}{hello}, 'world', 'request goes in and the answer comes back under Plack-style handles' or diag explain $e;

( $r, $e ) = call_it('big');
is length $r->{pad}, 300000, 'large answers with stderr output do not deadlock';

( $r, $e ) = call_it('bad');
is $e->{code}, 'bad_reply';
like $e->{message}, qr/no usable answer \(noise on stderr\)/, 'says what came back';

( $r, $e ) = call_it( 'slow', timeout => 1 );
is $e->{code}, 'timeout', 'gives up on a stuck helper';

done_testing;
