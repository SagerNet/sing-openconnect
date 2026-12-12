package openconnect

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type clientNetwork struct {
	dialer                    N.Dialer
	proxied                   bool
	tlsConfig                 *tls.Config
	mcaIdentity               *mcaIdentity
	clientCertificateAccess   sync.RWMutex
	clientCertificateSet      bool
	selectedClientCertificate []byte
	httpTransport             *http.Transport
	oidcToken                 string
}

func newClientNetwork(options ClientOptions) (*clientNetwork, error) {
	tlsConfig, mcaIdentity, err := buildClientTLS(options)
	if err != nil {
		return nil, err
	}
	n := &clientNetwork{
		dialer:               options.Dialer,
		proxied:              options.ProxiedDialer,
		tlsConfig:            tlsConfig,
		mcaIdentity:          mcaIdentity,
		clientCertificateSet: len(tlsConfig.Certificates) > 0 || tlsConfig.GetClientCertificate != nil,
	}
	if n.dialer == nil {
		n.dialer = &defaultClientDialer{
			tcp:       net.Dialer{KeepAlive: -1},
			udp:       net.Dialer{LocalAddr: &net.UDPAddr{Port: int(options.DTLSLocalPort)}},
			localPort: options.DTLSLocalPort,
		}
	}
	if options.Token != nil && options.Token.Mode == TokenModeOIDC {
		n.oidcToken = options.Token.Secret
	}
	wrapTLSClientCertificateSelection(tlsConfig, n.recordTLSClientCertificate)
	n.httpTransport = &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return n.dialer.DialContext(ctx, network, M.ParseSocksaddr(address))
		},
		TLSClientConfig:   n.tlsConfiguration("", "http/1.1"),
		DisableKeepAlives: options.HTTPKeepAliveDisabled,
	}
	return n, nil
}

func (n *clientNetwork) tlsConfiguration(hostname string, protocols ...string) *tls.Config {
	config := n.tlsConfig.Clone()
	if config.ServerName == "" {
		config.ServerName = hostname
	}
	config.NextProtos = protocols
	return config
}

func (n *clientNetwork) connectionPeerAddress(connection net.Conn) netip.Addr {
	if n.proxied {
		return netip.Addr{}
	}
	return parseConnectionAddress(connection.RemoteAddr())
}

func (n *clientNetwork) connectionLocalAddress(connection net.Conn) netip.Addr {
	if n.proxied {
		return netip.Addr{}
	}
	return parseConnectionAddress(connection.LocalAddr())
}

func parseConnectionAddress(address net.Addr) netip.Addr {
	if address == nil {
		return netip.Addr{}
	}
	host, _, err := net.SplitHostPort(address.String())
	if err != nil {
		return netip.Addr{}
	}
	parsed, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}
	}
	return parsed.Unmap()
}

func endpointPort(serverURL *url.URL) (uint16, error) {
	if serverURL == nil {
		return 0, E.New("endpoint URL is empty")
	}
	portText := serverURL.Port()
	if portText == "" {
		if strings.EqualFold(serverURL.Scheme, "https") {
			return 443, nil
		}
		return 0, E.New("endpoint has no port")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return 0, E.New("endpoint has an invalid port: ", portText)
	}
	return uint16(port), nil
}

func sameEndpoint(left *url.URL, right *url.URL) bool {
	if left == nil || right == nil || !strings.EqualFold(left.Scheme, right.Scheme) || !strings.EqualFold(left.Hostname(), right.Hostname()) {
		return false
	}
	leftPort, leftErr := endpointPort(left)
	rightPort, rightErr := endpointPort(right)
	return leftErr == nil && rightErr == nil && leftPort == rightPort
}

func peerDestinationHost(address netip.Addr, hostname string) string {
	if address.IsValid() {
		return address.String()
	}
	return hostname
}

type tunnelTLSSetup struct {
	conn *tls.Conn
	stop func() bool
}

func (n *clientNetwork) dialTunnelTLS(ctx context.Context, hostname string, address netip.Addr, port uint16, protocol string) (*tunnelTLSSetup, error) {
	raw, err := n.dialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort(peerDestinationHost(address, hostname), port))
	if err != nil {
		return nil, E.Cause(err, "connect ", protocol, " TCP transport")
	}
	return n.startTunnelTLS(ctx, raw, hostname, protocol)
}

func (n *clientNetwork) startTunnelTLS(ctx context.Context, raw net.Conn, hostname, protocol string) (*tunnelTLSSetup, error) {
	deadline := time.Now().Add(30 * time.Second)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	err := raw.SetDeadline(deadline)
	if err != nil {
		_ = raw.Close()
		return nil, E.Cause(err, "set ", protocol, " TLS connection deadline")
	}
	conn := tls.Client(raw, n.tlsConfiguration(hostname, "http/1.1"))
	err = conn.HandshakeContext(ctx)
	if err != nil {
		_ = raw.Close()
		return nil, E.Cause(err, "handshake ", protocol, " TLS transport")
	}
	return &tunnelTLSSetup{
		conn: conn,
		stop: context.AfterFunc(ctx, func() { _ = raw.Close() }),
	}, nil
}

func (s *tunnelTLSSetup) abort() {
	if s.stop != nil && s.stop() {
		_ = s.conn.NetConn().Close()
	}
}

func (s *tunnelTLSSetup) finish() error {
	err := s.conn.SetDeadline(time.Time{})
	if err != nil {
		return E.Cause(err, "clear TLS connection deadline")
	}
	if !s.stop() {
		return context.Canceled
	}
	s.stop = nil
	return nil
}

func (n *clientNetwork) resetTLSClientCertificate() {
	n.clientCertificateAccess.Lock()
	n.selectedClientCertificate = nil
	n.clientCertificateAccess.Unlock()
}

func (n *clientNetwork) recordTLSClientCertificate(certificate *tls.Certificate) {
	var leafCertificate []byte
	if certificate != nil && len(certificate.Certificate) > 0 {
		leafCertificate = append([]byte(nil), certificate.Certificate[0]...)
	}
	n.clientCertificateAccess.Lock()
	n.selectedClientCertificate = leafCertificate
	n.clientCertificateAccess.Unlock()
}

func (n *clientNetwork) selectedTLSClientCertificateDER() []byte {
	n.clientCertificateAccess.RLock()
	defer n.clientCertificateAccess.RUnlock()
	certificate := n.selectedClientCertificate
	if len(certificate) == 0 && len(n.tlsConfig.Certificates) > 0 && len(n.tlsConfig.Certificates[0].Certificate) > 0 {
		certificate = n.tlsConfig.Certificates[0].Certificate[0]
	}
	return append([]byte(nil), certificate...)
}
