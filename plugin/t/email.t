#!/usr/bin/perl
# The administrator email: things to do first, reminders separately. Run from plugin/: prove -I. -It/lib t/
use strict;
use warnings;
use FindBin;
use lib "$FindBin::Bin/stubs";
use Test::More;
use Koha::Plugin::Pro::Koha::TunnelPlus;

no warnings 'redefine';
local *Koha::Plugin::Pro::Koha::TunnelPlus::instance_name = sub {'central'};
my $p = Koha::Plugin::Pro::Koha::TunnelPlus->new( {} );
$p->store_data( { endpoint_host => 'vpn.example.org', listen_port => 51820 } );
my @a = (
    { id => 'ec2_security_group', status => 'info', title => 'make sure the security group allows UDP 51820', admin_action => 'add the rule' },
    { id => 'ec2_endpoint', status => 'fail', title => 'vpn.example.org does not resolve', admin_action => 'create the record' },
);
like $p->_actions_subject(@a), qr/1 change needed/, 'reminders are not counted as changes';
like $p->_actions_subject( $a[0] ), qr/please confirm/, 'only reminders';
my $body = $p->_actions_body( \@a );
like $body, qr/Needs doing:\s+1\. vpn\.example\.org does not resolve.*Please confirm[^\n]*\s+2\. make sure the security group/s, 'needed first, then reminders';
like $p->_actions_body( [ $a[0] ] ), qr/found\nnothing wrong/, 'reminder-only email does not sound alarming';
unlike $body, qr/nothing wrong/;
done_testing;
