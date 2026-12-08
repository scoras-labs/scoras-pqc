import Foundation

func sessionForTheOldDepot() -> URLSession {
    let configuration = URLSessionConfiguration.ephemeral
    configuration.tlsMinimumSupportedProtocolVersion = .TLSv10
    return URLSession(configuration: configuration)
}
