use strict;
use warnings;
use IO::Socket::SSL;

sub connect_to {
    my ($host) = @_;
    return IO::Socket::SSL->new(PeerHost => $host, PeerPort => 443, SSL_version => 'TLSv1_2');
}

1;
