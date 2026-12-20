package openconnect

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	AuthFormFieldText     = "text"
	AuthFormFieldPassword = "password"
	AuthFormFieldSelect   = "select"

	authFormFieldHidden = "hidden"
	authFormFieldToken  = "token"
)

const (
	authCacheUsername  = "username"
	authCachePassword  = "password"
	authCacheAuthGroup = "auth-group"
)

type AuthChallenge struct {
	ID      string
	Banner  string
	Message string
	Error   string
	Form    *AuthForm
	Browser *BrowserRequest
}

type AuthForm struct {
	Fields []AuthFormField
}

type AuthFormField struct {
	SubmissionKey string
	Name          string
	Label         string
	Kind          string
	Value         string
	Options       []AuthFormChoice
}

type AuthFormChoice struct {
	Value string
	Label string
}

type BrowserRequest struct {
	URL      string
	Callback *BrowserCallback
	Cookies  *BrowserCookies
	Headers  *BrowserHeaders
}

type BrowserCallback struct {
	Prefixes []string
}

type BrowserCookies struct {
	FinalURL   string
	Names      []string
	EarlyNames []string
}

type BrowserHeaders struct {
	Required     []string
	Alternatives []string
}

type BrowserCookie struct {
	Name  string
	Value string
}

type BrowserResult struct {
	FinalURL string
	Cookies  []BrowserCookie
	Header   http.Header
}

type AuthResponse struct {
	Form    *AuthFormResponse
	Browser *BrowserResult
}

type AuthFormResponse struct {
	Values map[string]string
}

type authenticationRequest struct {
	FormID         string
	Banner         string
	Message        string
	Error          string
	Browser        *BrowserRequest
	Fields         []authenticationRequestField
	ClearCacheKeys []string
}

type authenticationRequestField struct {
	SubmissionKey string
	Name          string
	Label         string
	Kind          string
	Value         string
	Options       []AuthFormChoice
	CacheKey      string
	Automatic     func(ctx context.Context) (string, error)
}

type authenticationResponse struct {
	Values        map[string]string
	BrowserResult *BrowserResult
}

type authChallenges struct {
	access  sync.Mutex
	pending *pendingAuthChallenge
	updated chan struct{}
}

type pendingAuthChallenge struct {
	challenge         AuthChallenge
	response          chan AuthResponse
	closeContinuation func() error
}

var authChallengeIdentifier atomic.Uint64

func (c *Client) PendingAuthChallenge() *AuthChallenge {
	challenges := &c.auth.challenges
	challenges.access.Lock()
	defer challenges.access.Unlock()
	if challenges.pending == nil {
		return nil
	}
	challenge := cloneAuthChallenge(challenges.pending.challenge)
	return &challenge
}

func (c *Client) AuthChallengeUpdated() <-chan struct{} {
	challenges := &c.auth.challenges
	challenges.access.Lock()
	defer challenges.access.Unlock()
	return challenges.updated
}

func (c *Client) CompleteAuthChallenge(id string, response AuthResponse) error {
	response = cloneAuthResponse(response)
	challenges := &c.auth.challenges
	challenges.access.Lock()
	defer challenges.access.Unlock()
	pending := challenges.pending
	if pending == nil || pending.challenge.ID != id {
		return ErrNoPendingAuthChallenge
	}
	if pending.challenge.Browser != nil {
		if err := validateBrowserResponse(pending.challenge.Browser, response); err != nil {
			return err
		}
	} else {
		if response.Form == nil || response.Browser != nil {
			return ErrInvalidAuthResponse
		}
		if err := validateAuthFormValues(pending.challenge.Form.Fields, response.Form.Values); err != nil {
			return err
		}
	}
	challenges.setPendingLocked(nil)
	pending.response <- response
	return nil
}

func (c *Client) CancelAuthChallenge(id string) error {
	challenges := &c.auth.challenges
	challenges.access.Lock()
	pending := challenges.pending
	if pending == nil || pending.challenge.ID != id {
		challenges.access.Unlock()
		return ErrNoPendingAuthChallenge
	}
	challenges.setPendingLocked(nil)
	challenges.access.Unlock()
	return pending.cancel()
}

func (a *clientAuthentication) close() error {
	a.challenges.access.Lock()
	pending := a.challenges.pending
	a.challenges.setPendingLocked(nil)
	a.challenges.access.Unlock()
	if pending != nil {
		return pending.cancel()
	}
	return nil
}

func (p *pendingAuthChallenge) cancel() error {
	close(p.response)
	if err := p.closeContinuation(); err != nil {
		return E.Cause(err, "cancel openconnect authentication continuation")
	}
	return nil
}

func (c *authChallenges) setPendingLocked(pending *pendingAuthChallenge) {
	c.pending = pending
	close(c.updated)
	c.updated = make(chan struct{})
}

func (c *authChallenges) wait(ctx context.Context, challenge AuthChallenge, closeContinuation func() error) (AuthResponse, error) {
	pending := &pendingAuthChallenge{
		challenge:         challenge,
		response:          make(chan AuthResponse, 1),
		closeContinuation: closeContinuation,
	}
	pending.challenge.ID = strconv.FormatUint(authChallengeIdentifier.Add(1), 10)
	c.access.Lock()
	if err := ctx.Err(); err != nil {
		c.access.Unlock()
		return AuthResponse{}, err
	}
	c.setPendingLocked(pending)
	c.access.Unlock()
	select {
	case <-ctx.Done():
		c.access.Lock()
		if c.pending == pending {
			c.setPendingLocked(nil)
		}
		c.access.Unlock()
		return AuthResponse{}, ctx.Err()
	case response, open := <-pending.response:
		if !open {
			return AuthResponse{}, ErrAuthChallengeCanceled
		}
		return response, nil
	}
}

func (a *clientAuthentication) answerRequest(ctx context.Context, request authenticationRequest, closeContinuation func() error) (*authenticationResponse, error) {
	if a.formsDisabled {
		return nil, markTerminal(E.Errors(ErrAuthenticationFailed, E.New("server requested an authentication form while password authentication is disabled")))
	}
	for _, key := range request.ClearCacheKeys {
		delete(a.credentials, key)
	}
	values := make(map[string]string, len(request.Fields))
	visibleFields := make([]AuthFormField, 0, len(request.Fields))
	seenKeys := make(map[string]struct{}, len(request.Fields))
	allVisibleFieldsAutomatic := true
	for i := range request.Fields {
		field := &request.Fields[i]
		if field.SubmissionKey == "" {
			field.SubmissionKey = request.FormID + ":" + field.Name + ":" + strconv.Itoa(i)
		}
		_, exists := seenKeys[field.SubmissionKey]
		if exists {
			return nil, markTerminal(E.New("duplicate openconnect authentication submission key: ", field.SubmissionKey))
		}
		seenKeys[field.SubmissionKey] = struct{}{}
		fieldValue := field.Value
		automatic := field.Automatic != nil
		if field.CacheKey != "" {
			if value, cached := a.credentials[field.CacheKey]; cached {
				fieldValue = value
				automatic = true
			}
		}
		entry, loaded := a.formEntry(request.FormID, field.SubmissionKey, field.Name)
		promote := loaded && entry.Promote
		if loaded && !promote {
			fieldValue = entry.Value
			automatic = true
		}
		if field.Kind == authFormFieldToken && field.Automatic == nil && fieldValue == "" {
			return nil, markTerminal(E.New("token field has no automatic token generator: ", field.Name))
		}
		if (field.Kind == authFormFieldHidden && !promote) || field.Kind == authFormFieldToken {
			if field.Automatic == nil {
				values[field.SubmissionKey] = fieldValue
			}
			continue
		}
		kind := field.Kind
		if kind == authFormFieldHidden {
			kind = AuthFormFieldText
		}
		if kind != AuthFormFieldText && kind != AuthFormFieldPassword && kind != AuthFormFieldSelect {
			return nil, markTerminal(E.New("unsupported openconnect authentication field kind: ", kind))
		}
		if kind == AuthFormFieldSelect && !authFormChoiceContains(field.Options, fieldValue) {
			fieldValue = field.Options[0].Value
			automatic = false
		}
		if automatic && field.Automatic == nil {
			values[field.SubmissionKey] = fieldValue
		} else {
			allVisibleFieldsAutomatic = false
		}
		visibleFields = append(visibleFields, AuthFormField{
			SubmissionKey: field.SubmissionKey,
			Name:          field.Name,
			Label:         field.Label,
			Kind:          kind,
			Value:         fieldValue,
			Options:       append([]AuthFormChoice(nil), field.Options...),
		})
	}
	response := &authenticationResponse{Values: values}
	if request.Browser != nil || len(request.Fields) == 0 || !allVisibleFieldsAutomatic {
		challenge := AuthChallenge{
			Banner:  request.Banner,
			Message: request.Message,
			Error:   request.Error,
			Browser: request.Browser,
		}
		if request.Browser == nil {
			challenge.Form = &AuthForm{Fields: visibleFields}
		}
		reply, err := a.challenges.wait(ctx, challenge, closeContinuation)
		if err != nil {
			return nil, err
		}
		response.BrowserResult = reply.Browser
		if reply.Form != nil {
			for _, field := range request.Fields {
				value, exists := reply.Form.Values[field.SubmissionKey]
				if !exists {
					continue
				}
				values[field.SubmissionKey] = value
				if field.CacheKey != "" {
					a.credentials[field.CacheKey] = value
				}
			}
		}
	}
	for _, field := range request.Fields {
		if field.Automatic == nil {
			continue
		}
		value, err := field.Automatic(ctx)
		if err != nil {
			return nil, err
		}
		values[field.SubmissionKey] = value
	}
	return response, nil
}

func validateBrowserResponse(request *BrowserRequest, response AuthResponse) error {
	if response.Form != nil || response.Browser == nil {
		return ErrInvalidAuthResponse
	}
	result := response.Browser
	switch {
	case request.Callback != nil:
		if result.FinalURL == "" || len(result.Cookies) != 0 || len(result.Header) != 0 {
			return ErrInvalidBrowserAuthentication
		}
		for _, prefix := range request.Callback.Prefixes {
			if strings.HasPrefix(result.FinalURL, prefix) {
				return nil
			}
		}
		return E.Errors(ErrInvalidBrowserAuthentication, E.New("browser callback URL did not match an accepted prefix"))
	case request.Cookies != nil:
		if result.FinalURL == "" && len(result.Header) == 0 && len(result.Cookies) == 1 {
			earlyCookie := result.Cookies[0]
			if earlyCookie.Value != "" && slices.Contains(request.Cookies.EarlyNames, earlyCookie.Name) {
				return nil
			}
		}
		if request.Cookies.FinalURL != "" && result.FinalURL != request.Cookies.FinalURL {
			return ErrInvalidBrowserAuthentication
		}
		if len(result.Cookies) != len(request.Cookies.Names) || len(result.Header) != 0 {
			return ErrInvalidBrowserAuthentication
		}
		seenCookieNames := make(map[string]struct{}, len(result.Cookies))
		for _, cookie := range result.Cookies {
			if cookie.Name == "" || cookie.Value == "" || !slices.Contains(request.Cookies.Names, cookie.Name) {
				return E.Errors(ErrInvalidBrowserAuthentication, E.New("browser result contains an unrequested cookie"))
			}
			if _, exists := seenCookieNames[cookie.Name]; exists {
				return E.Errors(ErrInvalidBrowserAuthentication, E.New("browser result contains a duplicate cookie"))
			}
			seenCookieNames[cookie.Name] = struct{}{}
		}
		return nil
	case request.Headers != nil:
		if result.FinalURL != "" || len(result.Cookies) != 0 || len(result.Header) == 0 {
			return ErrInvalidBrowserAuthentication
		}
		seenHeaderNames := make(map[string]struct{}, len(result.Header))
		for headerName := range result.Header {
			if !containsFold(request.Headers.Required, headerName) && !containsFold(request.Headers.Alternatives, headerName) {
				return E.Errors(ErrInvalidBrowserAuthentication, E.New("browser result contains an unrequested header"))
			}
			normalizedHeaderName := strings.ToLower(headerName)
			if _, exists := seenHeaderNames[normalizedHeaderName]; exists {
				return E.Errors(ErrInvalidBrowserAuthentication, E.New("browser result contains a duplicate header"))
			}
			seenHeaderNames[normalizedHeaderName] = struct{}{}
		}
		return nil
	default:
		return ErrInvalidBrowserAuthentication
	}
}

func containsFold(values []string, target string) bool {
	for _, value := range values {
		if strings.EqualFold(value, target) {
			return true
		}
	}
	return false
}

func (a *clientAuthentication) formEntry(formID string, submissionKey string, name string) (FormEntry, bool) {
	for _, entry := range slices.Backward(a.formEntries) {
		if entry.SubmissionKey != "" && entry.SubmissionKey == submissionKey {
			return entry, true
		}
	}
	for _, entry := range slices.Backward(a.formEntries) {
		if entry.SubmissionKey == "" && entry.FormID == formID && entry.Name == name {
			return entry, true
		}
	}
	return FormEntry{}, false
}

func cloneAuthChallenge(challenge AuthChallenge) AuthChallenge {
	if challenge.Form != nil {
		form := *challenge.Form
		form.Fields = append([]AuthFormField(nil), form.Fields...)
		for i := range form.Fields {
			form.Fields[i].Options = append([]AuthFormChoice(nil), form.Fields[i].Options...)
		}
		challenge.Form = &form
	}
	challenge.Browser = cloneBrowserRequest(challenge.Browser)
	return challenge
}

func cloneBrowserRequest(request *BrowserRequest) *BrowserRequest {
	if request == nil {
		return nil
	}
	cloned := *request
	if callback := request.Callback; callback != nil {
		cloned.Callback = &BrowserCallback{Prefixes: slices.Clone(callback.Prefixes)}
	}
	if cookies := request.Cookies; cookies != nil {
		cloned.Cookies = &BrowserCookies{
			FinalURL:   cookies.FinalURL,
			Names:      slices.Clone(cookies.Names),
			EarlyNames: slices.Clone(cookies.EarlyNames),
		}
	}
	if headers := request.Headers; headers != nil {
		cloned.Headers = &BrowserHeaders{
			Required:     slices.Clone(headers.Required),
			Alternatives: slices.Clone(headers.Alternatives),
		}
	}
	return &cloned
}

func cloneAuthResponse(response AuthResponse) AuthResponse {
	if response.Form != nil {
		form := *response.Form
		form.Values = maps.Clone(form.Values)
		response.Form = &form
	}
	if response.Browser != nil {
		browser := *response.Browser
		browser.Cookies = append([]BrowserCookie(nil), browser.Cookies...)
		browser.Header = browser.Header.Clone()
		response.Browser = &browser
	}
	return response
}

func validateAuthFormValues(fields []AuthFormField, values map[string]string) error {
	expected := make(map[string]AuthFormField, len(fields))
	for _, field := range fields {
		expected[field.SubmissionKey] = field
	}
	for submissionKey := range values {
		_, exists := expected[submissionKey]
		if !exists {
			return E.New("unknown openconnect authentication submission key: ", submissionKey)
		}
	}
	for submissionKey, field := range expected {
		value, exists := values[submissionKey]
		if !exists {
			return E.New("missing openconnect authentication submission key: ", submissionKey)
		}
		if field.Kind == AuthFormFieldSelect && !authFormChoiceContains(field.Options, value) {
			return E.New("invalid openconnect authentication selection for submission key: ", submissionKey)
		}
	}
	return nil
}

func authFormChoiceContains(choices []AuthFormChoice, value string) bool {
	for _, choice := range choices {
		if choice.Value == value {
			return true
		}
	}
	return false
}
