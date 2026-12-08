package report

import "crypto/tls"

// name gives the label of the group of a connection for the handshake log.
func name(id tls.CurveID) string {
	return id.String()
}

// negotiated says whether the handshake has chosen a group.
func negotiated(state tls.ConnectionState) bool {
	return state.CurveID != 0
}
