package openconnect

import (
	"context"
	"crypto/x509"
	"errors"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	clientReconnectInitialBackoff = time.Second
	clientReconnectMaximumBackoff = 60 * time.Second
)

type clientSession interface {
	Start() error
	Done() <-chan error
	WriteDataPacketBuffers(packetBuffers []*buf.Buffer) error
	Fail(err error)
	Close() error
	Ready() bool
	TunnelConfiguration() TunnelConfiguration
}

type clientSessionErrorClass uint8

const (
	clientSessionErrorRetryable clientSessionErrorClass = iota
	clientSessionErrorTerminal
)

func classifyClientSessionError(err error) clientSessionErrorClass {
	if err == nil {
		return clientSessionErrorRetryable
	}
	_, retryableAuthentication := E.Cast[*retryableAuthenticationError](err)
	if retryableAuthentication {
		return clientSessionErrorRetryable
	}
	terminal, isTerminal := E.Cast[interface{ Terminal() bool }](err)
	if isTerminal && terminal.Terminal() {
		return clientSessionErrorTerminal
	}
	if E.IsMulti(
		err,
		ErrMissingServer,
		ErrUnsupportedFlavor,
		ErrAuthenticationFailed,
		ErrInvalidBrowserAuthentication,
		ErrMaterialSourceConflict,
		ErrInvalidTLSMaterial,
		ErrDeprecatedCryptoDisabled,
		ErrProtocolNotSupported,
		errTunnelConfiguration,
	) {
		return clientSessionErrorTerminal
	}
	_, unknownAuthority := E.Cast[x509.UnknownAuthorityError](err)
	if unknownAuthority {
		return clientSessionErrorTerminal
	}
	_, hostnameError := E.Cast[x509.HostnameError](err)
	if hostnameError {
		return clientSessionErrorTerminal
	}
	_, certificateError := E.Cast[x509.CertificateInvalidError](err)
	if certificateError {
		return clientSessionErrorTerminal
	}
	return clientSessionErrorRetryable
}

func (c *Client) runSupervisor(ctx context.Context) {
	defer close(c.supervisorDone)
	c.finishSupervisor(c.maintainTunnel(ctx))
}

func (c *Client) maintainTunnel(ctx context.Context) error {
	var state obtainedSession
	defer func() { _ = closeObtainedSession(state) }()
	var established, rekey, reconnecting bool
	var remaining time.Duration
	backoff := clientReconnectInitialBackoff
	for c.waitResumed(ctx) {
		var err error
		var published bool
		if state == nil {
			c.network.resetTLSClientCertificate()
			state, err = c.auth.obtainSession(ctx, c.frontend)
		}
		if err == nil {
			reason := TunnelConfigurationEventInitial
			if rekey {
				reason = TunnelConfigurationEventRekey
			} else if established {
				reason = TunnelConfigurationEventReestablishment
			}
			published, err = c.runTunnel(ctx, state, reason)
		}
		if ctx.Err() != nil {
			return nil
		}
		if published {
			established = true
			rekey = false
			reconnecting = false
			backoff = clientReconnectInitialBackoff
			if errors.Is(err, ErrClientSuspended) || c.isSuspended() {
				continue
			}
		}
		if state != nil && errors.Is(err, ErrSessionRejected) {
			_ = state.Close()
			state = nil
			rekey = false
		} else if _, requested := E.Cast[*sessionRekeyError](err); state != nil && requested {
			rekey = true
			backoff = clientReconnectInitialBackoff
			continue
		} else if c.auth.handleRetry(err) && state != nil {
			_ = state.Close()
			state = nil
			rekey = false
			backoff = clientReconnectInitialBackoff
			continue
		} else if classifyClientSessionError(err) == clientSessionErrorTerminal {
			return err
		}
		if published {
			reconnecting = true
			remaining = c.reconnectTimeout
			if c.logger != nil {
				c.logger.DebugContext(ctx, "tunnel ended, retrying immediately: ", err)
			}
			continue
		}
		wait := backoff
		if reconnecting {
			if remaining <= 0 {
				return ErrReconnectTimeout
			}
			wait = min(wait, remaining)
			remaining -= wait
		}
		if c.logger != nil {
			c.logger.DebugContext(ctx, "session setup failed, retrying in ", wait, ": ", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		backoff = nextClientReconnectBackoff(backoff)
	}
	return nil
}

func (c *Client) runTunnel(ctx context.Context, state obtainedSession, reason TunnelConfigurationEventReason) (published bool, err error) {
	output := &sessionOutput{publisher: c.tunnel, incoming: make(chan *buf.Buffer, c.queueLength)}
	session, err := c.frontend.ConnectTunnel(ctx, state, output)
	if err != nil {
		return false, err
	}
	c.lifecycleAccess.Lock()
	if c.closed || c.terminalError != nil || ctx.Err() != nil {
		c.lifecycleAccess.Unlock()
		_ = session.Close()
		return false, ErrClientClosed
	}
	c.currentSession = session
	c.tunnel.access.Lock()
	c.tunnel.active = output
	c.tunnel.access.Unlock()
	c.lifecycleAccess.Unlock()
	defer func() {
		closeErr := session.Close()
		err = E.Append(err, closeErr, func(cause error) error {
			return E.Cause(cause, "close openconnect session")
		})
		output.stop()
		c.lifecycleAccess.Lock()
		c.currentSession = nil
		c.output = nil
		c.signalStateChangedLocked()
		c.lifecycleAccess.Unlock()
		output.drain()
	}()
	if err = session.Start(); err != nil {
		return false, err
	}
	configuration := session.TunnelConfiguration()
	c.lifecycleAccess.Lock()
	published = !c.closed && c.terminalError == nil && ctx.Err() == nil && output.publish(reason, configuration)
	if published {
		c.output = output
		c.signalStateChangedLocked()
	}
	suspended := c.resumed != nil
	c.lifecycleAccess.Unlock()
	if published && c.logger != nil {
		if reason == TunnelConfigurationEventInitial {
			c.logger.InfoContext(ctx, c.flavor, " tunnel established using ", c.ActiveTransport())
		} else {
			c.logger.InfoContext(ctx, c.flavor, " tunnel re-established using ", c.ActiveTransport())
		}
	}
	if suspended {
		session.Fail(ErrClientSuspended)
	}
	select {
	case <-ctx.Done():
		return published, ctx.Err()
	case err = <-session.Done():
		return published, err
	}
}

func closeObtainedSession(session obtainedSession) error {
	if session == nil {
		return nil
	}
	return session.Close()
}

func nextClientReconnectBackoff(backoff time.Duration) time.Duration {
	return min(2*backoff, clientReconnectMaximumBackoff)
}

func (c *Client) readySession() clientSession {
	c.lifecycleAccess.Lock()
	defer c.lifecycleAccess.Unlock()
	if c.closed || c.terminalError != nil || c.output == nil || !c.currentSession.Ready() {
		return nil
	}
	return c.currentSession
}

func (c *Client) finishSupervisor(err error) {
	c.lifecycleAccess.Lock()
	if c.closed || c.terminalError != nil {
		c.lifecycleAccess.Unlock()
		return
	}
	c.closed = err == nil
	c.terminalError = err
	c.tunnel.close()
	c.signalStateChangedLocked()
	session := c.currentSession
	c.supervisorCancel()
	c.lifecycleAccess.Unlock()
	c.outgoing.stop()
	if session != nil {
		session.Fail(err)
	}
}

func (c *Client) isSuspended() bool {
	c.lifecycleAccess.Lock()
	defer c.lifecycleAccess.Unlock()
	return c.resumed != nil
}

func (c *Client) waitResumed(ctx context.Context) bool {
	for ctx.Err() == nil {
		c.lifecycleAccess.Lock()
		resumed := c.resumed
		c.lifecycleAccess.Unlock()
		if resumed == nil {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-resumed:
		}
	}
	return false
}

func (c *Client) signalStateChangedLocked() {
	close(c.stateChanged)
	c.stateChanged = make(chan struct{})
}
