package Modern::Perl;
# Minimal stand-in so the pure tests run without Koha's dependencies installed.
use strict;
use warnings;
use feature ();
sub import { strict->import; warnings->import; feature->import(':5.16'); }
1;
