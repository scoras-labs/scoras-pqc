#include <boost/asio/ssl.hpp>

namespace ssl = boost::asio::ssl;

ssl::context context() {
    return ssl::context(ssl::context::tlsv12_client);
}
