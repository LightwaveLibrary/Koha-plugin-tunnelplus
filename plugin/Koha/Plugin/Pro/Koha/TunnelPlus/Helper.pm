package Koha::Plugin::Pro::Koha::TunnelPlus::Helper;

# Talks to the root helper (helper/tunnelplus-helper, installed once by helper/install.sh).
# The plugin never runs anything as root itself: it sends one JSON request on stdin to
#   sudo -n /usr/local/sbin/tunnelplus-helper <command>
# and reads one JSON answer from stdout. sudoers allows only that one program, and the helper
# works out which Koha instance is calling from SUDO_USER, so one tenant can't touch another.

use Modern::Perl;
use Fcntl ();
use IO::Select;
use POSIX ();
use JSON::PP;

our $HELPER  = '/usr/local/sbin/tunnelplus-helper';
our $SUDO    = '/usr/bin/sudo';
our $TIMEOUT = 30;
our @COMMANDS = qw(version status preflight setup apply teardown stop start uninstall connections);

my $json = JSON::PP->new->utf8->canonical;

# Returns ( $answer_hashref, undef ) on success or ( undef, $error_hashref ) on failure.
# Errors carry a code the pages can explain: not_installed, sudo_denied, timeout, failed, bad_reply.
sub call {
    my ( $command, $input, %opts ) = @_;
    die "Unknown helper command $command\n" unless grep { $_ eq $command } @COMMANDS;

    return ( undef, { code => 'not_installed', message => "$HELPER is not installed" } )
        unless $opts{helper} || -x $HELPER;
    my @cmd = $opts{argv} ? @{ $opts{argv} } : ( $SUDO, '-n', $opts{helper} // $HELPER, $command );

    # Koha runs under Plack, where STDIN and STDOUT are not real files, so IPC::Open3 and
    # system() would leave the helper writing into the void ("exit 0" with no answer). The child
    # is wired up at the file-descriptor level instead, which works whatever Perl's handles are.
    my ( $out, $err, $exit ) = _run( \@cmd, $json->encode( $input // {} ), $opts{timeout} // $TIMEOUT );
    return ( undef, { code => 'timeout', message => "The helper did not answer within $TIMEOUT seconds" } )
        if $exit eq 'timeout';
    return ( undef, { code => 'failed', message => "Could not run the helper: $exit" } ) if $exit =~ /^error/;

    # sudo itself refused: the sudoers rule for this instance is missing.
    if ( $err =~ /a password is required|not allowed to execute|may not run sudo|sudo:/ && $out eq '' ) {
        return ( undef, { code => 'sudo_denied', message => _first_line($err) } );
    }

    my $answer = eval { $json->decode($out) };
    return ( undef, { code => 'bad_reply',
        message => 'The helper gave no usable answer (' . ( _first_line( $err || $out ) || "exit $exit, no output" ) . ')' } )
        unless ref $answer eq 'HASH';
    return ( undef, { code => $answer->{error_code} // 'failed', message => $answer->{error} // 'Unknown error' } )
        if !$answer->{ok} || $exit;
    return ( $answer, undef );
}

# Runs @$cmd with $stdin on its fd 0, collecting fds 1 and 2. Returns ( $stdout, $stderr, $exit )
# where $exit is a number, 'timeout' or 'error: ...'.
sub _run {
    my ( $cmd, $stdin, $timeout ) = @_;
    my ( $in_r, $in_w, $out_r, $out_w, $err_r, $err_w );
    pipe( $in_r, $in_w ) && pipe( $out_r, $out_w ) && pipe( $err_r, $err_w ) or return ( '', '', "error: pipe: $!" );
    my $pid = fork;
    return ( '', '', "error: fork: $!" ) unless defined $pid;
    if ( $pid == 0 ) {
        # Move the pipe ends above fd 9 first: under Plack, a pipe can itself land on fd 0-2.
        my @high = map { fcntl( $_, Fcntl::F_DUPFD(), 10 ) // POSIX::_exit(127) } $in_r, $out_w, $err_w;
        POSIX::dup2( $high[$_], $_ ) // POSIX::_exit(127) for 0 .. 2;
        POSIX::close($_) for @high, grep { defined && $_ > 2 } map { fileno $_ } $in_w, $out_r, $err_r;
        { no warnings 'exec'; exec { $cmd->[0] } @$cmd; }
        POSIX::_exit(127);    # never run Plack's or Koha's cleanup in the child
    }
    close $in_r; close $out_w; close $err_w;
    local $SIG{PIPE} = 'IGNORE';
    print {$in_w} $stdin;
    close $in_w;

    my %buf = ( fileno($out_r) => '', fileno($err_r) => '' );
    my $sel = IO::Select->new( $out_r, $err_r );
    my $deadline = time + $timeout;
    while ( $sel->count ) {
        my $left = $deadline - time;
        if ( $left <= 0 ) { kill 'KILL', $pid; waitpid $pid, 0; return ( '', '', 'timeout' ) }
        for my $fh ( $sel->can_read($left) ) {
            my $n = sysread $fh, my $chunk, 65536;
            if ($n) { $buf{ fileno $fh } .= $chunk } else { $sel->remove($fh); }
        }
    }
    my ( $o, $e ) = ( $buf{ fileno $out_r }, $buf{ fileno $err_r } );
    close $out_r; close $err_r;
    waitpid $pid, 0;
    return ( $o, $e, $? == -1 ? 'error: wait failed' : ( $? >> 8 ) );
}

sub _first_line {
    my ($s) = @_;
    ($s) = split /\n/, ( $s // '' );
    return $s // '';
}

1;
