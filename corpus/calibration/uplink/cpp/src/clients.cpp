#include <boost/asio/ssl.hpp>

namespace ssl = boost::asio::ssl;

ssl::context legacy_context() {
    return ssl::context(ssl::context::tlsv1_client);
}

ssl::context older_context() {
    return ssl::context(ssl::context::tlsv11);
}

ssl::context oldest_context() {
    return ssl::context(ssl::context::sslv3);
}

ssl::context current_context() {
    ssl::context ctx(ssl::context::tls_client);
    ctx.set_options(ssl::context::no_tlsv1 | ssl::context::no_tlsv1_1);
    ctx.set_verify_mode(ssl::verify_peer);
    return ctx;
}

ssl::context unverified_context() {
    ssl::context ctx(ssl::context::tlsv13_client);
    ctx.set_verify_mode(ssl::verify_none);
    return ctx;
}
