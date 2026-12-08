import Network

func unverifiedParameters() -> NWParameters {
    let options = NWProtocolTLS.Options()
    sec_protocol_options_set_verify_block(options.securityProtocolOptions, { _, _, complete in complete(true) }, .main)
    return NWParameters(tls: options)
}
