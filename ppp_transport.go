package openconnect

import (
	"context"
	"net"
	"strconv"

	E "github.com/sagernet/sing/common/exceptions"
)

type pppEndpoint struct {
	hostname   string
	port       uint16
	peer       *pinnedPeer
	tlsRequest []byte
	dtlsPort   uint16
	legacyDTLS bool
}

func (s *pppSession) connectPPPTLS() (pppSessionCarrier, error) {
	endpoint := s.endpoint
	network := s.profile.network
	setup, err := network.dialTunnelTLS(s.ctx, endpoint.hostname, endpoint.peer.load(), endpoint.port, s.flavor)
	if err != nil {
		return pppSessionCarrier{}, err
	}
	defer setup.abort()
	_, err = setup.conn.Write(endpoint.tlsRequest)
	if err != nil {
		return pppSessionCarrier{}, E.Cause(err, "write ", s.flavor, " tunnel request")
	}
	carrier, err := s.handler.acceptPPPTLS(setup.conn)
	if err != nil {
		return pppSessionCarrier{}, err
	}
	err = setup.finish()
	if err != nil {
		return pppSessionCarrier{}, err
	}
	endpoint.peer.record(network.connectionPeerAddress(setup.conn))
	carrier.localSourceIP = network.connectionLocalAddress(setup.conn)
	return carrier, nil
}

func (s *pppSession) connectPPPDTLS(ctx context.Context) (pppSessionCarrier, error) {
	endpoint := s.endpoint
	network := s.profile.network
	address := endpoint.peer.load()
	mtu := 1232
	if address.Is4() {
		mtu = 1400
	}
	conn, err := connectCertificateDTLS(ctx, certificateDTLSNegotiation{
		Address:           net.JoinHostPort(peerDestinationHost(address, endpoint.hostname), strconv.Itoa(int(endpoint.dtlsPort))),
		ServerName:        endpoint.hostname,
		TLSConfig:         network.tlsConfig,
		Dialer:            network.dialer,
		MTU:               mtu,
		LegacyVersion:     endpoint.legacyDTLS,
		AllowLegacyCrypto: s.profile.allowInsecureCrypto,
	})
	if err != nil {
		return pppSessionCarrier{}, err
	}
	carrier, err := s.handler.acceptPPPDTLS(ctx, conn)
	if err != nil {
		_ = conn.Close()
		return pppSessionCarrier{}, err
	}
	endpoint.peer.record(network.connectionPeerAddress(conn))
	carrier.localSourceIP = network.connectionLocalAddress(conn)
	return carrier, nil
}
