use strict;
use warnings;
use IO::Socket::SSL;

# Every version but the old ones: TLS 1.2 and TLS 1.3 stay.
sub connect_to {
    my ($host) = @_;
    return IO::Socket::SSL->new(PeerHost => $host, PeerPort => 443, SSL_version => 'SSLv23:!SSLv3:!TLSv1:!TLSv1_1');
}

1;
