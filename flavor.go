package openconnect

import (
	"context"
	"net/url"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const (
	FlavorAnyConnect = "anyconnect"
	FlavorGP         = "gp"
	FlavorFortinet   = "fortinet"
	FlavorF5         = "f5"
	FlavorPulse      = "pulse"
	FlavorNC         = "nc"
)

type obtainedSession interface {
	Close() error
}

type flavorFrontend interface {
	BeginAuthentication(attempt *authenticationAttempt) authContinuation
	ConnectTunnel(ctx context.Context, session obtainedSession, output *sessionOutput) (clientSession, error)
}

type authContinuation interface {
	Advance(ctx context.Context, response *authenticationResponse) (obtainedSession, *authenticationRequest, error)
	Close() error
}

type clientProfile struct {
	serverURL            *url.URL
	network              *clientNetwork
	ctx                  context.Context
	logger               logger.ContextLogger
	reportedOS           string
	userAgent            string
	localHostname        string
	noUDP                bool
	ipv6Disabled         bool
	externalAuthDisabled bool
	allowInsecureCrypto  bool
	mtu                  uint32
	baseMTU              uint32
	dpdInterval          time.Duration
	trojanInterval       time.Duration
}

func newFlavorFrontend(options ClientOptions, serverURL *url.URL, network *clientNetwork) (flavorFrontend, error) {
	switch options.Flavor {
	case FlavorAnyConnect, FlavorGP, FlavorPulse:
		if options.ReportedOS == "" {
			options.ReportedOS = defaultReportedOS()
		}
		switch options.ReportedOS {
		case "linux", "linux-64", "win", "mac-intel", "android", "apple-ios":
		default:
			return nil, E.New("unsupported ", options.Flavor, " reported OS: ", options.ReportedOS)
		}
	case FlavorNC:
		if err := validateNCTNCCOptions(options.TNCC); err != nil {
			return nil, err
		}
	}
	profile := &clientProfile{
		serverURL:            serverURL,
		network:              network,
		ctx:                  options.Context,
		logger:               options.Logger,
		reportedOS:           options.ReportedOS,
		userAgent:            options.UserAgent,
		localHostname:        options.LocalHostname,
		noUDP:                options.NoUDP,
		ipv6Disabled:         options.IPv6Disabled,
		externalAuthDisabled: options.ExternalAuthDisabled,
		allowInsecureCrypto:  options.AllowInsecureCrypto,
		mtu:                  options.MTU,
		baseMTU:              options.BaseMTU,
		dpdInterval:          options.DPDInterval,
		trojanInterval:       options.TrojanInterval,
	}
	switch options.Flavor {
	case FlavorAnyConnect:
		return &anyConnectFrontend{profile: &anyConnectProfile{
			clientProfile:       profile,
			version:             options.Version,
			mobile:              options.Mobile,
			csd:                 options.CSD,
			dtlsCipherSuites:    options.DTLSCipherSuites,
			dtls12CipherSuites:  options.DTLS12CipherSuites,
			compressionDisabled: options.CompressionDisabled,
			compressionMode:     options.CompressionMode,
			xmlPostDisabled:     options.XMLPostDisabled,
		}}, nil
	case FlavorGP:
		return &gpFrontend{profile: profile, hip: options.HIP}, nil
	case FlavorFortinet:
		return &fortinetFrontend{profile: profile, hostCheck: options.FortinetHostCheck}, nil
	case FlavorF5:
		return &f5Frontend{profile: profile}, nil
	case FlavorPulse:
		return &pulseFrontend{profile: profile}, nil
	case FlavorNC:
		return &ncFrontend{profile: profile, tncc: options.TNCC}, nil
	default:
		return nil, E.Extend(ErrUnsupportedFlavor, options.Flavor)
	}
}
