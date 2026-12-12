package openconnect

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

type pinnedPeer struct {
	access  sync.Mutex
	address netip.Addr
}

func (p *pinnedPeer) record(address netip.Addr) {
	p.access.Lock()
	defer p.access.Unlock()
	if !p.address.IsValid() {
		p.address = address
	}
}

func (p *pinnedPeer) load() netip.Addr {
	p.access.Lock()
	defer p.access.Unlock()
	return p.address
}

func (n *clientNetwork) dialPinned(ctx context.Context, network, hostname string, port uint16, peer *pinnedPeer) (net.Conn, error) {
	destination := M.ParseSocksaddrHostPort(peerDestinationHost(peer.load(), hostname), port)
	connection, err := n.dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	peer.record(n.connectionPeerAddress(connection))
	return connection, nil
}

func (n *clientNetwork) newPinnedHTTPClient(serverURL *url.URL, peer *pinnedPeer, jar http.CookieJar, protocol string) (*http.Client, *http.Transport, error) {
	expectedPort, err := endpointPort(serverURL)
	if err != nil {
		return nil, nil, err
	}
	transport := n.httpTransport.Clone()
	expectedHostname := serverURL.Hostname()
	transport.DialContext = func(ctx context.Context, network string, address string) (net.Conn, error) {
		hostname, portText, err := net.SplitHostPort(address)
		if err != nil {
			return nil, E.Cause(err, "parse ", protocol, " accepted endpoint destination")
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || !strings.EqualFold(hostname, expectedHostname) || uint16(port) != expectedPort {
			return nil, E.New(protocol, " request attempted to dial outside the accepted endpoint")
		}
		connection, err := n.dialPinned(ctx, network, expectedHostname, expectedPort, peer)
		if err != nil {
			return nil, E.Cause(err, "dial ", protocol, " accepted endpoint")
		}
		return connection, nil
	}
	return n.newHTTPClient(transport, jar), transport, nil
}
