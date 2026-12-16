package C4::Context;
# Stand-in for tests: system preferences in a hash, a database that accepts anything.
our %PREFS;
our %CONFIG;
our $USERENV;
sub preference { $PREFS{ $_[1] } }
sub config { $CONFIG{ $_[1] } }
sub set_preference { $PREFS{ $_[1] } = $_[2] }
sub userenv { $USERENV }
sub IsSuperLibrarian { 0 }
sub dbh { bless {}, 'C4::Context::FakeDBH' }
package C4::Context::FakeDBH;
sub do { 1 }
sub selectall_arrayref { [] }
sub selectcol_arrayref { [] }
sub selectrow_array { (0) }
sub selectrow_hashref { undef }
1;
