package Koha::Libraries;
# Stand-in for tests: libraries in a hash (code => IP field), names in %NAMES.
our %LIBS;
our %NAMES;
sub find { my ( $c, $code ) = @_; defined $code && exists $LIBS{$code} ? bless( { code => $code }, 'Koha::Library' ) : undef }
sub search { my @l = map { bless( { code => $_ }, 'Koha::Library' ) } sort keys %LIBS; bless { list => \@l }, 'Koha::Libraries::Set' }
package Koha::Libraries::Set;
sub as_list { @{ $_[0]{list} } }
sub next { shift @{ $_[0]{list} } }
package Koha::Library;
sub branchcode { $_[0]{code} }
sub branchname { $Koha::Libraries::NAMES{ $_[0]{code} } // $_[0]{code} }
sub branchip { my $s = shift; if (@_) { $Koha::Libraries::LIBS{ $s->{code} } = shift; return $s } $Koha::Libraries::LIBS{ $s->{code} } }
sub store { $_[0] }
1;
