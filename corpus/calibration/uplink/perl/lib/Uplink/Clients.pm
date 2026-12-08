package Uplink::Clients;

use strict;
use warnings;
use IO::Socket::SSL;
use LWP::UserAgent;

sub legacy {
    my ($host) = @_;
    return IO::Socket::SSL->new(PeerHost => $host, PeerPort => 443, SSL_version => 'TLSv1');
}

sub current {
    my ($host) = @_;
    return IO::Socket::SSL->new(PeerHost => $host, PeerPort => 443, SSL_version => 'TLSv1_3');
}

sub without_old {
    my ($host) = @_;
    return IO::Socket::SSL->new(PeerHost => $host, PeerPort => 443, SSL_version => 'SSLv23:!SSLv3:!TLSv1:!TLSv1_1');
}

sub unverified {
    my ($host) = @_;
    return IO::Socket::SSL->new(PeerHost => $host, PeerPort => 443, SSL_verify_mode => SSL_VERIFY_NONE);
}

sub agent {
    return LWP::UserAgent->new(ssl_opts => { verify_hostname => 0 });
}

sub checked_agent {
    return LWP::UserAgent->new(ssl_opts => { verify_hostname => 1 });
}

1;
