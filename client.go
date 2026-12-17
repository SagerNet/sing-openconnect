package openconnect

import (
	"context"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const (
	defaultClientVersion            = "v9.21"
	defaultReconnectTimeout         = 300 * time.Second
	defaultDataPacketQueueCapacity  = 32
	defaultCertificateExpiryWarning = 60 * 24 * time.Hour
	minimumConfiguredMTU            = header.IPv4MinimumProcessableDatagramSize
)

var errSessionRestartRequested = E.New("session restart requested")

type Client struct {
	ctx              context.Context
	logger           logger.ContextLogger
	flavor           string
	reconnectTimeout time.Duration
	network          *clientNetwork
	frontend         flavorFrontend
	auth             *clientAuthentication
	tunnel           *tunnelPublisher
	queueLength      int
	outgoing         *dataPacketWriter
	lifecycleAccess  sync.Mutex
	started          bool
	closed           bool
	resumed          chan struct{}
	cancelActive     context.CancelCauseFunc
	cancelTunnel     context.CancelCauseFunc
	terminalError    error
	lastError        error
	currentSession   clientSession
	output           *sessionOutput
	stateChanged     chan struct{}
	supervisorCancel context.CancelFunc
	supervisorDone   chan struct{}
	closeOnce        sync.Once
	closeErr         error
}

func NewClient(options ClientOptions) (*Client, error) {
	options = cloneClientOptions(options)
	if options.Context == nil {
		options.Context = context.Background()
	}
	if options.Server == "" {
		return nil, ErrMissingServer
	}
	if options.Flavor == "" {
		options.Flavor = FlavorAnyConnect
	}
	if options.Version == "" {
		options.Version = defaultClientVersion
	}
	if options.LocalHostname == "" {
		options.LocalHostname, _ = os.Hostname()
		if options.LocalHostname == "" {
			options.LocalHostname = "localhost"
		}
	}
	if options.CompressionMode == "" {
		options.CompressionMode = CompressionModeStateless
	}
	if options.ReconnectTimeout == 0 {
		options.ReconnectTimeout = defaultReconnectTimeout
	}
	if options.MTU != 0 && options.MTU < minimumConfiguredMTU {
		options.MTU = minimumConfiguredMTU
	}
	if options.BaseMTU != 0 && options.BaseMTU < minimumConfiguredMTU {
		options.BaseMTU = minimumConfiguredMTU
	}
	if options.DPDInterval > 0 && options.DPDInterval < 2*time.Second {
		options.DPDInterval = 2 * time.Second
	}
	if options.QueueLength == 0 {
		options.QueueLength = defaultDataPacketQueueCapacity
	}
	if options.Token != nil && options.Token.SecretPath != "" {
		if options.Token.Secret != "" {
			return nil, E.New("token secret and secret path cannot both be configured")
		}
		secretContent, secretErr := loadMaterial(Material{Path: options.Token.SecretPath})
		if secretErr != nil {
			return nil, E.Cause(secretErr, "load token secret")
		}
		options.Token.Secret = strings.TrimSpace(string(secretContent))
	}
	err := validateClientOptions(options)
	if err != nil {
		return nil, err
	}
	serverURL, err := parseServerURL(options.Server)
	if err != nil {
		return nil, err
	}
	network, err := newClientNetwork(options)
	if err != nil {
		return nil, err
	}
	frontend, err := newFlavorFrontend(options, serverURL, network)
	if err != nil {
		return nil, err
	}
	return &Client{
		ctx:              options.Context,
		logger:           options.Logger,
		flavor:           options.Flavor,
		reconnectTimeout: options.ReconnectTimeout,
		frontend:         frontend,
		network:          network,
		auth:             newClientAuthentication(options),
		tunnel:           newTunnelPublisher(options),
		queueLength:      int(options.QueueLength),
		outgoing:         newDataPacketWriter(int(options.QueueLength)),
		stateChanged:     make(chan struct{}),
	}, nil
}

func validateClientOptions(options ClientOptions) error {
	for name, value := range map[string]string{
		"DTLS cipher suites":     options.DTLSCipherSuites,
		"DTLS 1.2 cipher suites": options.DTLS12CipherSuites,
		"local hostname":         options.LocalHostname,
		"user agent":             options.UserAgent,
		"version":                options.Version,
	} {
		if strings.ContainsAny(value, "\x00\r\n") {
			return E.New(name, " contains an invalid protocol character")
		}
	}
	if options.Mobile != nil {
		for name, value := range map[string]string{
			"mobile platform version": options.Mobile.PlatformVersion,
			"mobile device type":      options.Mobile.DeviceType,
			"mobile device unique ID": options.Mobile.DeviceUniqueID,
		} {
			if value == "" {
				return E.New(name, " cannot be empty")
			}
			if strings.ContainsAny(value, "\x00\r\n") {
				return E.New(name, " contains an invalid protocol character")
			}
		}
	}
	if options.ReconnectTimeout < 0 {
		return E.New("reconnect timeout cannot be negative")
	}
	if options.TLSConfig.CertificateExpiryWarning < 0 {
		return E.New("certificate expiry warning cannot be negative")
	}
	if options.TLSConfig.CertificateExpiryWarningDisabled && options.TLSConfig.CertificateExpiryWarning != 0 {
		return E.New("certificate expiry warning cannot be configured and disabled together")
	}
	if options.TrojanInterval < 0 {
		return E.New("trojan interval cannot be negative")
	}
	if options.DPDInterval < 0 || options.DPDInterval > time.Duration(1<<63-1)/2 {
		return E.New("DPD interval is outside the supported range")
	}
	if options.MTU > cstpMaximumMTU || options.BaseMTU > cstpMaximumMTU {
		return E.New("MTU exceeds wire limit")
	}
	if uint64(options.QueueLength) > uint64(^uint(0)>>1) {
		return E.New("packet queue length exceeds platform limit")
	}
	switch options.CompressionMode {
	case CompressionModeStateless, CompressionModeAll:
	default:
		return E.New("unsupported compression mode: ", options.CompressionMode)
	}
	if options.CompressionDisabled && options.CompressionMode != CompressionModeStateless {
		return E.New("compression_disabled conflicts with compression mode ", options.CompressionMode)
	}
	for _, entry := range options.FormEntries {
		if entry.SubmissionKey == "" && (entry.FormID == "" || entry.Name == "") {
			return E.New("form entry requires a submission key or a form ID and field name")
		}
		if entry.Promote && entry.Value != "" {
			return E.New("promoted form entry cannot also provide a value")
		}
	}
	if options.Token == nil {
		return nil
	}
	if options.Token.Secret == "" {
		return E.New("software token requires a secret")
	}
	switch options.Token.Mode {
	case TokenModeTOTP, TokenModeSToken, TokenModeOIDC:
	case TokenModeHOTP:
		if options.Token.UpdateCounter == nil {
			return E.New("HOTP token requires an update counter callback")
		}
	default:
		return E.New("unsupported openconnect software token mode: ", options.Token.Mode)
	}
	return nil
}

func cloneClientOptions(options ClientOptions) ClientOptions {
	options.FormEntries = append([]FormEntry(nil), options.FormEntries...)
	options.TLSConfig.PeerFingerprints = append([]string(nil), options.TLSConfig.PeerFingerprints...)
	options.TLSConfig.CertificateAuthority.Content = append([]byte(nil), options.TLSConfig.CertificateAuthority.Content...)
	options.TLSConfig.Certificate.Content = append([]byte(nil), options.TLSConfig.Certificate.Content...)
	options.TLSConfig.Key.Content = append([]byte(nil), options.TLSConfig.Key.Content...)
	options.TLSConfig.MCACertificate.Content = append([]byte(nil), options.TLSConfig.MCACertificate.Content...)
	options.TLSConfig.MCAKey.Content = append([]byte(nil), options.TLSConfig.MCAKey.Content...)
	if options.TLSConfig.Config != nil {
		options.TLSConfig.Config = cloneTLSConfig(options.TLSConfig.Config)
	}
	if options.Token != nil {
		token := *options.Token
		options.Token = &token
	}
	if options.Mobile != nil {
		mobile := *options.Mobile
		options.Mobile = &mobile
	}
	if options.CSD != nil {
		csd := *options.CSD
		options.CSD = &csd
	}
	if options.HIP != nil {
		hip := *options.HIP
		options.HIP = &hip
	}
	if options.TNCC != nil {
		tncc := *options.TNCC
		tncc.Certificates = append([]Material(nil), options.TNCC.Certificates...)
		for certificateIndex := range tncc.Certificates {
			tncc.Certificates[certificateIndex].Content = append([]byte(nil), tncc.Certificates[certificateIndex].Content...)
		}
		options.TNCC = &tncc
	}
	if options.FortinetHostCheck != nil {
		fortinetHostCheck := *options.FortinetHostCheck
		options.FortinetHostCheck = &fortinetHostCheck
	}
	return options
}

func defaultReportedOS() string {
	switch runtime.GOOS {
	case "darwin":
		return "mac-intel"
	case "windows":
		return "win"
	case "android":
		return "android"
	case "ios":
		return "apple-ios"
	default:
		if strconv.IntSize == 64 {
			return "linux-64"
		}
		return "linux"
	}
}

func (c *Client) Start() error {
	c.lifecycleAccess.Lock()
	if c.started {
		c.lifecycleAccess.Unlock()
		return nil
	}
	if c.closed {
		c.lifecycleAccess.Unlock()
		return ErrClientClosed
	}
	supervisorContext, cancelSupervisor := context.WithCancel(c.ctx)
	c.supervisorCancel = cancelSupervisor
	c.supervisorDone = make(chan struct{})
	c.outgoing.start()
	c.started = true
	c.lifecycleAccess.Unlock()
	if c.tunnel.onConfiguration != nil {
		go c.tunnel.dispatch(c.completeConfiguration, c.finishSupervisor)
	}
	go c.runSupervisor(supervisorContext)
	return nil
}

type ClientStatus struct {
	// Ready reports that a tunnel is established and its configuration was handled by OnTunnelConfiguration.
	Ready bool
	// Suspended reports that the client is idle until Resume is called.
	Suspended     bool
	TerminalError error
	// LastError is why the latest attempt failed or the tunnel ended, until another tunnel is established.
	LastError error
}

func (c *Client) Status() ClientStatus {
	c.lifecycleAccess.Lock()
	defer c.lifecycleAccess.Unlock()
	status := ClientStatus{
		Ready:         c.readyLocked(),
		Suspended:     c.resumed != nil,
		TerminalError: c.terminalError,
		LastError:     c.lastError,
	}
	if c.closed && status.TerminalError == nil {
		status.TerminalError = ErrClientClosed
	}
	return status
}

// StatusUpdated must be called before Status, so that no change between the two is missed.
func (c *Client) StatusUpdated() <-chan struct{} {
	c.lifecycleAccess.Lock()
	defer c.lifecycleAccess.Unlock()
	return c.stateChanged
}

func (c *Client) RestartSession() {
	c.lifecycleAccess.Lock()
	if c.cancelTunnel != nil {
		c.cancelTunnel(errSessionRestartRequested)
	}
	session := c.currentSession
	c.lastError = nil
	c.signalStateChangedLocked()
	c.lifecycleAccess.Unlock()
	c.network.httpTransport.CloseIdleConnections()
	if session != nil {
		session.Fail(errSessionRestartRequested)
	}
}

func (c *Client) Suspend() {
	c.lifecycleAccess.Lock()
	if c.resumed != nil || c.closed {
		c.lifecycleAccess.Unlock()
		return
	}
	c.resumed = make(chan struct{})
	if c.cancelActive != nil {
		c.cancelActive(ErrClientSuspended)
	}
	challenges := &c.auth.challenges
	challenges.access.Lock()
	if challenges.pending != nil {
		challenges.setPendingLocked(nil)
	}
	challenges.access.Unlock()
	if c.output != nil {
		c.output.stop()
		c.output = nil
	}
	session := c.currentSession
	c.signalStateChangedLocked()
	c.lifecycleAccess.Unlock()
	if session != nil {
		session.Fail(ErrClientSuspended)
	}
}

func (c *Client) Resume() {
	c.lifecycleAccess.Lock()
	if c.resumed != nil {
		close(c.resumed)
		c.resumed = nil
		c.lastError = nil
		c.signalStateChangedLocked()
	}
	c.lifecycleAccess.Unlock()
}

func (c *Client) WaitReady(ctx context.Context) error {
	for {
		transportUpdated := c.ActiveTransportUpdated()
		c.lifecycleAccess.Lock()
		stateChanged := c.stateChanged
		terminalError := c.terminalError
		closed := c.closed
		suspended := c.resumed != nil
		ready := c.readyLocked()
		c.lifecycleAccess.Unlock()
		if terminalError != nil {
			return terminalError
		}
		if closed {
			return ErrClientClosed
		}
		if suspended {
			return ErrClientSuspended
		}
		if ready {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-stateChanged:
		case <-transportUpdated:
		}
	}
}

// ReadDataPacket returns a caller-owned copy of the next packet.
func (c *Client) ReadDataPacket(ctx context.Context) ([]byte, error) {
	packetBuffer, err := c.ReadDataPacketBuffer(ctx)
	if err != nil {
		return nil, err
	}
	payload := append([]byte(nil), packetBuffer.Bytes()...)
	packetBuffer.Release()
	return payload, nil
}

// ReadDataPackets transfers ownership of the returned buffers to the caller, which must release each buffer.
func (c *Client) ReadDataPackets(ctx context.Context) ([]*buf.Buffer, error) {
	first, incoming, err := c.readDataPacket(ctx)
	if err != nil {
		return nil, err
	}
	packets := make([]*buf.Buffer, 1, 1+len(incoming))
	packets[0] = first
	for len(packets) < cap(packets) {
		select {
		case packet := <-incoming:
			packets = append(packets, packet)
		default:
			return packets, nil
		}
	}
	return packets, nil
}

// ReadDataPacketBuffer transfers ownership of the returned buffer to the caller, which must release it.
func (c *Client) ReadDataPacketBuffer(ctx context.Context) (*buf.Buffer, error) {
	packet, _, err := c.readDataPacket(ctx)
	return packet, err
}

func (c *Client) readDataPacket(ctx context.Context) (*buf.Buffer, <-chan *buf.Buffer, error) {
	for {
		c.lifecycleAccess.Lock()
		stateChanged := c.stateChanged
		terminalError := c.terminalError
		closed := c.closed
		var incoming <-chan *buf.Buffer
		if c.output != nil && c.output.configured {
			incoming = c.output.incoming
		}
		c.lifecycleAccess.Unlock()
		if terminalError != nil {
			return nil, nil, terminalError
		}
		if closed {
			return nil, nil, ErrClientClosed
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-stateChanged:
		case packet := <-incoming:
			return packet, incoming, nil
		}
	}
}

// WriteDataPacket copies packet before returning.
func (c *Client) WriteDataPacket(packet []byte) error {
	return c.WriteDataPackets([][]byte{packet})
}

// WriteDataPackets copies every packet before returning.
func (c *Client) WriteDataPackets(packets [][]byte) error {
	if len(packets) == 0 {
		return nil
	}
	return c.WriteDataPacketBuffers(newPacketBuffersFrom(packets))
}

// WriteDataPacketBuffers takes ownership of every buffer and releases them before returning.
func (c *Client) WriteDataPacketBuffers(packetBuffers []*buf.Buffer) error {
	if len(packetBuffers) == 0 {
		return nil
	}
	session := c.readySession()
	if session == nil {
		buf.ReleaseMulti(packetBuffers)
		return ErrDataChannelNotReady
	}
	return c.outgoing.write(session, packetBuffers)
}

func (c *Client) Ready() bool {
	return c.readySession() != nil
}

func (c *Client) DroppedIncomingDataPackets() uint64 {
	return 0
}

func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.lifecycleAccess.Lock()
		c.closed = true
		c.tunnel.close()
		if c.supervisorCancel != nil {
			c.supervisorCancel()
		}
		session := c.currentSession
		supervisorDone := c.supervisorDone
		c.signalStateChangedLocked()
		c.lifecycleAccess.Unlock()
		c.outgoing.stop()
		if err := c.auth.close(); err != nil {
			c.closeErr = E.Errors(c.closeErr, err)
		}
		if session != nil {
			sessionCloseErr := session.Close()
			if sessionCloseErr != nil {
				c.closeErr = E.Append(c.closeErr, sessionCloseErr, func(cause error) error {
					return E.Cause(cause, "close openconnect session")
				})
			}
		}
		if supervisorDone != nil {
			<-supervisorDone
		}
		c.outgoing.wait()
		c.network.httpTransport.CloseIdleConnections()
	})
	return c.closeErr
}
