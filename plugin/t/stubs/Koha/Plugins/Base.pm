package Koha::Plugins::Base;
# Stand-in for tests: plugin data kept in memory.
sub new { bless { _data => {} }, shift }
sub retrieve_data { my ( $s, $k ) = @_; $s->{_data}{$k} }
sub store_data { my ( $s, $h ) = @_; $s->{_data}{$_} = $h->{$_} for keys %$h; 1 }
sub get_qualified_table_name { "t_$_[1]" }
sub bundle_path { '/var/lib/koha/library/plugins/Koha/Plugin/Pro/Koha/TunnelPlus' }
1;
