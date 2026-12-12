package openconnect

import (
	"net/http"
	"net/url"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

func parseServerURL(server string) (*url.URL, error) {
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	serverURL, err := url.Parse(server)
	if err != nil {
		return nil, E.Cause(err, "parse openconnect server")
	}
	if serverURL.Scheme != "https" || serverURL.Hostname() == "" {
		return nil, E.New("server must be an HTTPS host")
	}
	if serverURL.User != nil {
		return nil, E.New("server must not contain URL user information")
	}
	if serverURL.RawQuery != "" || serverURL.Fragment != "" {
		return nil, E.New("server must not contain a query or fragment")
	}
	return serverURL, nil
}

func (n *clientNetwork) newHTTPClient(transport *http.Transport, jar http.CookieJar) *http.Client {
	var roundTripper http.RoundTripper = transport
	if n.oidcToken != "" {
		roundTripper = &oidcBearerRoundTripper{base: transport, token: n.oidcToken}
	}
	return &http.Client{
		Transport: roundTripper,
		Jar:       jar,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func validateHTTPSRequestURL(requestURL *url.URL) error {
	if requestURL == nil || requestURL.Scheme != "https" || requestURL.Hostname() == "" {
		return E.New("request URL must be an HTTPS host")
	}
	if requestURL.User != nil {
		return E.New("request URL must not contain user information")
	}
	return nil
}
