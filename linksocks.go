package cfsolver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/linksocks/linksocks/linksocks"
	"github.com/rs/zerolog"
)

// LinkSocksManager manages the LinkSocks client lifecycle using the library directly
type LinkSocksManager struct {
	apiBase       string
	apiKey        string
	apiClient     *http.Client
	upstreamProxy string

	mu             sync.Mutex
	client         linkSocksProvider
	cancelFunc     context.CancelFunc
	config         *LinkSocksConfig
	connectorToken string
	connected      bool
	renewCancel    context.CancelFunc
}

// LinkSocksConfig represents the configuration from the API
type LinkSocksConfig struct {
	URL            string `json:"url"`
	Token          string `json:"token"`
	ConnectorToken string `json:"connector_token"`
	// TTL is the tunnel token's remaining validity in seconds; the service
	// closes the tunnel once it lapses. Zero means no expiry was reported.
	TTL int `json:"ttl"`
	// UpdatedAt records when the current TTL window started locally.
	UpdatedAt time.Time `json:"-"`
}

// GetWsURL converts HTTP(S) URL to WS(S) URL
func (c *LinkSocksConfig) GetWsURL() string {
	if c.URL == "" {
		return ""
	}
	if strings.HasPrefix(c.URL, "https://") {
		return "wss://" + c.URL[8:]
	} else if strings.HasPrefix(c.URL, "http://") {
		return "ws://" + c.URL[7:]
	}
	return c.URL
}

// linkSocksProvider is the LinkSocks client surface the manager drives. Tests
// replace it through newLinkSocksProvider with a deterministic double.
type linkSocksProvider interface {
	Connect(ctx context.Context) error
	Close()
	Connected() <-chan struct{}
}

// libraryProvider adapts the linksocks client to linkSocksProvider.
type libraryProvider struct {
	client *linksocks.LinkSocksClient
}

// Connect starts the underlying client.
func (p *libraryProvider) Connect(ctx context.Context) error { return p.client.Connect(ctx) }

// Close stops the underlying client.
func (p *libraryProvider) Close() { p.client.Close() }

// Connected reports when the tunnel is established.
func (p *libraryProvider) Connected() <-chan struct{} { return p.client.Connected }

// newLinkSocksProvider builds a provider client for a token; replaced in tests.
var newLinkSocksProvider = func(token string, opt *linksocks.ClientOption) linkSocksProvider {
	return &libraryProvider{client: linksocks.NewLinkSocksClient(token, opt)}
}

// LinkSocks lifecycle tuning: how long a connect may take, the retry bounds
// after a failed renewal, and the fraction of the token TTL after which the
// tunnel is renewed.
const (
	linkSocksConnectTimeout = 10 * time.Second
	linkSocksRenewRetryMin  = 1 * time.Second
	linkSocksRenewRetryMax  = 30 * time.Second
	linkSocksRenewPercent   = 90
)

// NewLinkSocksManager creates a new LinkSocks manager
func NewLinkSocksManager(apiBase, apiKey string, apiClient *http.Client, upstreamProxy string) *LinkSocksManager {
	return &LinkSocksManager{
		apiBase:       apiBase,
		apiKey:        apiKey,
		apiClient:     apiClient,
		upstreamProxy: upstreamProxy,
	}
}

// fetchConfig requests a fresh LinkSocks configuration from the API
func (m *LinkSocksManager) fetchConfig() (*LinkSocksConfig, error) {
	body, err := m.postLinkSocks("/getLinkSocks", nil)
	if err != nil {
		return nil, err
	}
	return parseLinkSocksConfig(body)
}

// parseLinkSocksConfig decodes and validates a LinkSocks API configuration.
func parseLinkSocksConfig(body []byte) (*LinkSocksConfig, error) {
	var config LinkSocksConfig
	if err := json.Unmarshal(body, &config); err != nil {
		return nil, fmt.Errorf("failed to parse linksocks config: %w", err)
	}

	if config.URL == "" || config.Token == "" {
		return nil, fmt.Errorf("invalid linksocks config: missing url or token")
	}

	config.UpdatedAt = time.Now()
	return &config, nil
}

// postLinkSocks sends a credentialed POST to the LinkSocks API and returns the
// response body. Non-2xx responses are reported with their status code so the
// caller can distinguish an expired credential from a transient failure.
func (m *LinkSocksManager) postLinkSocks(path string, payload interface{}) ([]byte, error) {
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("failed to encode linksocks request: %w", err)
		}
		body = strings.NewReader(string(encoded))
	}

	req, err := http.NewRequest("POST", m.apiBase+path, body)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if m.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+m.apiKey)
	}

	resp, err := m.apiClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to get linksocks config: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &linkSocksHTTPError{statusCode: resp.StatusCode, body: string(data)}
	}
	return data, nil
}

// linkSocksHTTPError is a non-2xx response from the LinkSocks API.
type linkSocksHTTPError struct {
	statusCode int
	body       string
}

func (e *linkSocksHTTPError) Error() string {
	return fmt.Sprintf("failed to get linksocks config: HTTP %d: %s", e.statusCode, e.body)
}

// isExpiredCredential reports whether err means the credential being renewed
// is no longer valid on the service.
func (e *linkSocksHTTPError) isExpiredCredential() bool {
	return e.statusCode == http.StatusGone
}

// getConfig fetches LinkSocks configuration once and caches it (internal, no lock)
func (m *LinkSocksManager) getConfig() (*LinkSocksConfig, error) {
	if m.config != nil {
		return m.config, nil
	}

	config, err := m.fetchConfig()
	if err != nil {
		return nil, err
	}

	m.config = config
	return m.config, nil
}

// GetConfig fetches LinkSocks configuration from the API
func (m *LinkSocksManager) GetConfig() (*LinkSocksConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.getConfig()
}

// Connect starts the LinkSocks client as a reverse proxy provider
func (m *LinkSocksManager) Connect() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.connected && m.client != nil {
		return nil
	}

	// Get config from API
	config, err := m.getConfig()
	if err != nil {
		return err
	}

	started, err := m.connectClient(context.Background(), config)
	if err != nil {
		return err
	}

	m.applyStartedLocked(config, started)
	m.startRenewalLocked()
	log.Println("LinkSocks provider connected")
	return nil
}

// startedClient is one connected client generation plus the cancel that stops it.
type startedClient struct {
	client linkSocksProvider
	cancel context.CancelFunc
}

// connectClient builds a client for config and waits until it is connected.
// parent bounds the wait (renewal and Close pass their context so an
// in-progress connect can be cancelled).
func (m *LinkSocksManager) connectClient(parent context.Context, config *LinkSocksConfig) (*startedClient, error) {
	if parent == nil {
		parent = context.Background()
	}
	client := newLinkSocksProvider(config.Token, m.clientOption(config))

	// A context per client generation lets a renewal stop exactly one client.
	ctx, cancel := context.WithCancel(parent)
	go func() {
		// Stopping a generation cancels its context; only real failures are logged.
		if err := client.Connect(ctx); err != nil && ctx.Err() == nil {
			log.Printf("LinkSocks client error: %v", err)
		}
	}()

	// Wait for connection with timeout
	timer := time.NewTimer(linkSocksConnectTimeout)
	defer timer.Stop()
	select {
	case <-client.Connected():
		return &startedClient{client: client, cancel: cancel}, nil
	case <-parent.Done():
		cancel()
		client.Close()
		return nil, parent.Err()
	case <-timer.C:
		cancel()
		client.Close()
		return nil, fmt.Errorf("timeout waiting for LinkSocks connection")
	}
}

// applyStartedLocked swaps in a connected client generation (internal, caller
// holds m.mu).
func (m *LinkSocksManager) applyStartedLocked(config *LinkSocksConfig, started *startedClient) {
	m.client = started.client
	m.cancelFunc = started.cancel
	m.config = config

	// Use connector token from config
	m.connectorToken = config.ConnectorToken
	if m.connectorToken == "" {
		m.connectorToken = fmt.Sprintf("connector-%d", time.Now().UnixNano())
	}

	m.connected = true
}

// stopClient stops the context and client of one generation.
func stopClient(started *startedClient) {
	if started == nil {
		return
	}
	if started.cancel != nil {
		started.cancel()
	}
	if started.client != nil {
		started.client.Close()
	}
}

// clientOption builds the LinkSocks client options for a configuration
func (m *LinkSocksManager) clientOption(config *LinkSocksConfig) *linksocks.ClientOption {
	// Create a quiet logger for linksocks
	logger := zerolog.New(os.Stderr).Level(zerolog.WarnLevel)

	// Build client options
	opt := linksocks.DefaultClientOption().
		WithWSURL(config.GetWsURL()).
		WithReverse(true). // Run as reverse proxy provider
		WithReconnect(true).
		WithReconnectDelay(5 * time.Second).
		WithLogger(logger).
		WithThreads(1)

	// Parse and set upstream proxy if provided
	if m.upstreamProxy != "" {
		proxyAddr, proxyUser, proxyPass, proxyType := parseProxyURL(m.upstreamProxy)
		if proxyAddr != "" {
			opt = opt.WithUpstreamProxy(proxyAddr)
			if proxyUser != "" || proxyPass != "" {
				opt = opt.WithUpstreamAuth(proxyUser, proxyPass)
			}
			if proxyType == "socks5" {
				opt = opt.WithUpstreamProxyType(linksocks.ProxyTypeSocks5)
			} else {
				opt = opt.WithUpstreamProxyType(linksocks.ProxyTypeHTTP)
			}
		}
	}

	return opt
}

// startRenewalLocked launches the tunnel renewal loop when the API reported a
// token TTL (internal, caller holds m.mu).
func (m *LinkSocksManager) startRenewalLocked() {
	if m.renewCancel != nil || m.ttlLocked() <= 0 {
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	m.renewCancel = cancel
	go m.renewLoop(ctx)
}

// ttlLocked returns the current tunnel token TTL (internal, caller holds m.mu).
func (m *LinkSocksManager) ttlLocked() time.Duration {
	if m.config == nil || m.config.TTL <= 0 {
		return 0
	}
	return time.Duration(m.config.TTL) * time.Second
}

// renewLoop extends the tunnel before its token TTL lapses. The client's own
// reconnect loop only retries the token it was built with, so an expired token
// cannot recover without refreshing it on the service.
func (m *LinkSocksManager) renewLoop(ctx context.Context) {
	for {
		m.mu.Lock()
		ttl, wait := m.nextRenewDelayLocked()
		m.mu.Unlock()
		if ttl <= 0 {
			return
		}

		// Renew once 90% of the TTL has passed.
		if !sleepWithContext(ctx, wait) {
			return
		}

		for {
			err := m.renew(ctx)
			if err == nil {
				break
			}
			if ctx.Err() != nil {
				return
			}

			retry := ttl / 10
			if retry < linkSocksRenewRetryMin {
				retry = linkSocksRenewRetryMin
			}
			if retry > linkSocksRenewRetryMax {
				retry = linkSocksRenewRetryMax
			}
			log.Printf("LinkSocks tunnel renewal failed: %v; retrying in %s", err, retry)
			if !sleepWithContext(ctx, retry) {
				return
			}
		}
	}
}

// nextRenewDelayLocked returns the TTL and how long until the next renewal is
// due (90% of the current TTL window, measured from when it started).
func (m *LinkSocksManager) nextRenewDelayLocked() (time.Duration, time.Duration) {
	ttl := m.ttlLocked()
	if ttl <= 0 {
		return 0, 0
	}

	wait := ttl * linkSocksRenewPercent / 100
	if m.config != nil && !m.config.UpdatedAt.IsZero() {
		if remaining := wait - time.Since(m.config.UpdatedAt); remaining > 0 {
			wait = remaining
		} else {
			wait = 0
		}
	}
	return ttl, wait
}

// renew extends the TTL of the tunnel in place. The tunnel URL and tokens stay
// the same, so the running client and its connections are left untouched.
// When the service no longer recognises the credential (410) it falls back to
// a fresh /getLinkSocks tunnel and swaps in a new client.
func (m *LinkSocksManager) renew(ctx context.Context) error {
	m.mu.Lock()
	if m.client == nil || m.config == nil {
		m.mu.Unlock()
		return nil
	}
	current := *m.config
	m.mu.Unlock()

	fresh, err := m.renewConfig(current)
	if err == nil {
		m.mu.Lock()
		if m.config != nil && m.client != nil {
			m.config.TTL = fresh.TTL
			if fresh.TTL > 0 {
				m.config.UpdatedAt = time.Now()
			}
		}
		m.mu.Unlock()
		log.Printf("LinkSocks tunnel renewed in place (ttl=%ds)", fresh.TTL)
		return nil
	}

	var apiErr *linkSocksHTTPError
	if !errors.As(err, &apiErr) || !apiErr.isExpiredCredential() {
		return err
	}
	log.Printf("LinkSocks credential no longer renewable (%v); requesting a new tunnel", err)
	fresh, err = m.fetchConfig()
	if err != nil {
		return err
	}

	started, err := m.connectClient(ctx, fresh)
	if err != nil {
		return err
	}

	// Swap only if the manager was not closed while the new client connected.
	m.mu.Lock()
	if m.client == nil || m.renewCancel == nil {
		m.mu.Unlock()
		stopClient(started)
		return nil
	}
	previous := &startedClient{client: m.client, cancel: m.cancelFunc}
	m.applyStartedLocked(fresh, started)
	m.mu.Unlock()

	stopClient(previous)
	log.Printf("LinkSocks tunnel rebuilt with a fresh token (ttl=%ds)", fresh.TTL)
	return nil
}

// renewConfig calls the dedicated renewal endpoint with the credential in use.
func (m *LinkSocksManager) renewConfig(current LinkSocksConfig) (*LinkSocksConfig, error) {
	payload := map[string]string{
		"url":   current.URL,
		"token": current.Token,
	}
	if current.ConnectorToken != "" {
		payload["connector_token"] = current.ConnectorToken
	}

	body, err := m.postLinkSocks("/renewLinkSocks", payload)
	if err != nil {
		return nil, err
	}
	return parseLinkSocksConfig(body)
}

// sleepWithContext waits for d or until ctx is done; it reports whether the
// full duration passed.
func sleepWithContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// GetConnectorToken returns the connector token for API requests
func (m *LinkSocksManager) GetConnectorToken() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.connectorToken
}

// GetWsURL returns the WebSocket URL for API requests
func (m *LinkSocksManager) GetWsURL() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.config != nil {
		return m.config.GetWsURL()
	}
	return ""
}

// Close terminates the LinkSocks client and its renewal loop
func (m *LinkSocksManager) Close() error {
	m.mu.Lock()
	if m.renewCancel != nil {
		m.renewCancel()
		m.renewCancel = nil
	}

	previous := &startedClient{client: m.client, cancel: m.cancelFunc}
	m.client = nil
	m.cancelFunc = nil
	// Drop the cached config so a later connect cannot reuse an expired token.
	m.config = nil
	m.connected = false
	m.mu.Unlock()

	stopClient(previous)
	return nil
}

// parseProxyURL parses a proxy URL and returns address, username, password, and type
func parseProxyURL(proxyURL string) (addr, user, pass, proxyType string) {
	if proxyURL == "" {
		return "", "", "", ""
	}

	// Determine proxy type from scheme
	if strings.HasPrefix(proxyURL, "socks5://") {
		proxyType = "socks5"
		proxyURL = proxyURL[9:]
	} else if strings.HasPrefix(proxyURL, "http://") {
		proxyType = "http"
		proxyURL = proxyURL[7:]
	} else if strings.HasPrefix(proxyURL, "https://") {
		proxyType = "http"
		proxyURL = proxyURL[8:]
	} else {
		proxyType = "http"
	}

	// Parse auth and host
	if idx := strings.LastIndex(proxyURL, "@"); idx != -1 {
		auth := proxyURL[:idx]
		addr = proxyURL[idx+1:]
		if colonIdx := strings.Index(auth, ":"); colonIdx != -1 {
			user = auth[:colonIdx]
			pass = auth[colonIdx+1:]
		} else {
			user = auth
		}
	} else {
		addr = proxyURL
	}

	// Remove trailing path if any
	if idx := strings.Index(addr, "/"); idx != -1 {
		addr = addr[:idx]
	}

	return addr, user, pass, proxyType
}
