package openconnect

import (
	"context"
	"sync"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	TransportCSTP = "cstp"
	TransportGPST = "gpst"
	TransportTLS  = "tls"
	TransportDTLS = "dtls"
	TransportIFT  = "ift"
	TransportONCP = "oncp"
	TransportESP  = "esp"
)

type tunnelPublisher struct {
	access           sync.Mutex
	active           *sessionOutput
	transport        string
	transportUpdated chan struct{}
	configuration    TunnelConfiguration
	ipv6Disabled     bool
	onConfiguration  func(TunnelConfigurationEvent) error
	wake             *sync.Cond
	events           []publishedConfiguration
	closed           bool
}

type publishedConfiguration struct {
	output *sessionOutput
	event  TunnelConfigurationEvent
}

type sessionOutput struct {
	publisher  *tunnelPublisher
	incoming   chan *buf.Buffer
	published  bool
	pending    *TunnelConfiguration
	configured bool
}

func newTunnelPublisher(options ClientOptions) *tunnelPublisher {
	p := &tunnelPublisher{
		transportUpdated: make(chan struct{}),
		ipv6Disabled:     options.IPv6Disabled,
		onConfiguration:  options.OnTunnelConfiguration,
	}
	p.wake = sync.NewCond(&p.access)
	return p
}

func (c *Client) ActiveTransport() string {
	c.tunnel.access.Lock()
	defer c.tunnel.access.Unlock()
	return c.tunnel.transport
}

func (c *Client) ActiveTransportUpdated() <-chan struct{} {
	c.tunnel.access.Lock()
	defer c.tunnel.access.Unlock()
	return c.tunnel.transportUpdated
}

func (c *Client) TunnelConfiguration() TunnelConfiguration {
	c.tunnel.access.Lock()
	defer c.tunnel.access.Unlock()
	return cloneTunnelConfiguration(c.tunnel.configuration)
}

func (o *sessionOutput) deliver(ctx context.Context, packet *buf.Buffer) {
	if packet == nil {
		return
	}
	if packet.IsEmpty() {
		packet.Release()
		return
	}
	select {
	case o.incoming <- packet:
	case <-ctx.Done():
		packet.Release()
	}
}

func (o *sessionOutput) drain() {
	for {
		select {
		case packet := <-o.incoming:
			packet.Release()
		default:
			return
		}
	}
}

func (o *sessionOutput) setTransport(transport string) {
	p := o.publisher
	p.access.Lock()
	if p.active == o {
		p.setTransportLocked(transport)
	}
	p.access.Unlock()
}

func (p *tunnelPublisher) setTransportLocked(transport string) {
	if p.transport != transport {
		p.transport = transport
		close(p.transportUpdated)
		p.transportUpdated = make(chan struct{})
	}
}

func (o *sessionOutput) stop() {
	p := o.publisher
	p.access.Lock()
	if p.active == o {
		p.active = nil
		p.setTransportLocked("")
	}
	p.access.Unlock()
}

func (o *sessionOutput) publish(reason TunnelConfigurationEventReason, configuration TunnelConfiguration) bool {
	p := o.publisher
	p.access.Lock()
	defer p.access.Unlock()
	if p.active != o {
		return false
	}
	if o.pending != nil {
		configuration = *o.pending
		o.pending = nil
	}
	o.published = true
	p.configureLocked(o, reason, configuration)
	return true
}

func (o *sessionOutput) updateConfiguration(reason TunnelConfigurationEventReason, configuration TunnelConfiguration) {
	p := o.publisher
	p.access.Lock()
	defer p.access.Unlock()
	if p.active != o {
		return
	}
	if !o.published {
		o.pending = &configuration
		return
	}
	p.configureLocked(o, reason, configuration)
}

func (p *tunnelPublisher) configureLocked(output *sessionOutput, reason TunnelConfigurationEventReason, configuration TunnelConfiguration) {
	p.configuration = normalizeTunnelConfiguration(configuration, p.ipv6Disabled)
	if p.onConfiguration == nil {
		return
	}
	p.events = append(p.events, publishedConfiguration{output, TunnelConfigurationEvent{
		Reason:        reason,
		Configuration: p.configuration,
	}})
	p.wake.Signal()
}

func (p *tunnelPublisher) dispatch(complete func(*sessionOutput), fail func(*sessionOutput, error)) {
	for {
		p.access.Lock()
		for len(p.events) == 0 && !p.closed {
			p.wake.Wait()
		}
		if p.closed {
			p.access.Unlock()
			return
		}
		output, event := p.events[0].output, p.events[0].event
		p.events[0] = publishedConfiguration{}
		p.events = p.events[1:]
		current := p.active == output
		p.access.Unlock()
		if !current {
			continue
		}
		event.Configuration = cloneTunnelConfiguration(event.Configuration)
		if err := p.onConfiguration(event); err != nil {
			fail(output, E.Errors(errTunnelConfiguration, E.Cause(err, "apply openconnect tunnel configuration")))
			continue
		}
		complete(output)
	}
}

func (p *tunnelPublisher) close() {
	p.access.Lock()
	p.active = nil
	p.setTransportLocked("")
	p.closed = true
	p.events = nil
	p.wake.Signal()
	p.access.Unlock()
}
