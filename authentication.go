package openconnect

import (
	"context"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"
)

type clientAuthentication struct {
	cookie        string
	token         *TokenOptions
	formEntries   []FormEntry
	formsDisabled bool
	credentials   map[string]string
	challenges    authChallenges
}

type authenticationAttempt struct {
	cookie      string
	token       *softwareTokenGenerator
	tokenMode   string
	credentials map[string]string
}

func newClientAuthentication(options ClientOptions) *clientAuthentication {
	auth := &clientAuthentication{
		cookie:        options.Cookie,
		token:         options.Token,
		formEntries:   options.FormEntries,
		formsDisabled: options.Flavor == FlavorAnyConnect && options.PasswordAuthenticationDisabled,
		credentials:   make(map[string]string),
		challenges:    authChallenges{updated: make(chan struct{})},
	}
	if options.Username != "" {
		auth.credentials[authCacheUsername] = options.Username
	}
	if options.Password != "" {
		auth.credentials[authCachePassword] = options.Password
	}
	if options.AuthGroup != "" {
		auth.credentials[authCacheAuthGroup] = options.AuthGroup
	}
	return auth
}

func (a *clientAuthentication) obtainSession(ctx context.Context, frontend flavorFrontend) (session obtainedSession, err error) {
	attempt := &authenticationAttempt{
		cookie:      a.cookie,
		token:       newSoftwareTokenGenerator(a.token),
		credentials: a.credentials,
	}
	if a.token != nil {
		attempt.tokenMode = a.token.Mode
	}
	continuation := frontend.BeginAuthentication(attempt)
	closeContinuation := sync.OnceValue(continuation.Close)
	defer func() {
		if err == nil || ctx.Err() == nil {
			a.cookie = ""
		}
		if err != nil {
			err = E.Append(err, closeContinuation(), func(cause error) error {
				return E.Cause(cause, "close openconnect authentication continuation")
			})
		}
	}()
	var response *authenticationResponse
	for {
		session, request, advanceErr := continuation.Advance(ctx, response)
		if advanceErr != nil {
			return nil, advanceErr
		}
		if session != nil {
			return session, nil
		}
		response, err = a.answerRequest(ctx, *request, closeContinuation)
		if err != nil {
			return nil, err
		}
	}
}

func (a *clientAuthentication) handleRetry(err error) bool {
	retry, loaded := E.Cast[*retryableAuthenticationError](err)
	if loaded {
		for _, key := range retry.cacheKeys {
			delete(a.credentials, key)
		}
	}
	return loaded
}

func (a *authenticationAttempt) rejectPassword() {
	delete(a.credentials, authCachePassword)
}

func (a *authenticationAttempt) group() string {
	return a.credentials[authCacheAuthGroup]
}

func (a *authenticationAttempt) selectGroup(group string) {
	if group == "" {
		delete(a.credentials, authCacheAuthGroup)
	} else {
		a.credentials[authCacheAuthGroup] = group
	}
}

func (a *authenticationAttempt) matchGroup(choices []AuthFormChoice) {
	group := a.group()
	if group == "" {
		return
	}
	for _, choice := range choices {
		if group == choice.Value || group == choice.Label {
			a.credentials[authCacheAuthGroup] = choice.Value
			return
		}
	}
	delete(a.credentials, authCacheAuthGroup)
}
