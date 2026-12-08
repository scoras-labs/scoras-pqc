#include <boost/asio/ssl.hpp>

namespace ssl = boost::asio::ssl;

ssl::context old_context() {
    return ssl::context(ssl::context::tlsv1_client);
}
