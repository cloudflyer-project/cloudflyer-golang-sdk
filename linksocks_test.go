package cfsolver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/linksocks/linksocks/linksocks"
)

// fakeProvider is a deterministic linkSocksProvider double.
type fakeProvider struct {
	token     string
	connectCh chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

func newFakeProvider(token string) *fakeProvider {
	return &fakeProvider{
		token:     token,
		connectCh: make(chan struct{}),
		closed:    make(chan struct{}),
	}
}

// Connect reports readiness immediately and blocks until the client context ends.
func (p *fakeProvider) Connect(ctx context.Context) error {
	close(p.connectCh)
	<-ctx.Done()
	return ctx.Err()
}

func (p *fakeProvider) Close() {
	p.closeOnce.Do(func() { close(p.closed) })
}

func (p *fakeProvider) Connected() <-chan struct{} { return p.connectCh }

func (p *fakeProvider) isClosed() bool {
	select {
	case <-p.closed:
		return true
	default:
		return false
	}
}

// providerCapture replaces newLinkSocksProvider and records every provider the
// manager creates.
type providerCapture struct {
	mu   sync.Mutex
	list []*fakeProvider
}

func captureProviders(t *testing.T) *providerCapture {
	t.Helper()
	capture := &providerCapture{}
	original := newLinkSocksProvider
	newLinkSocksProvider = func(token string, opt *linksocks.ClientOption) linkSocksProvider {
		provider := newFakeProvider(token)
		capture.mu.Lock()
		capture.list = append(capture.list, provider)
		capture.mu.Unlock()
		return provider
	}
	t.Cleanup(func() { newLinkSocksProvider = original })
	return capture
}

func (c *providerCapture) snapshot() []*fakeProvider {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*fakeProvider(nil), c.list...)
}

// linkSocksAPIServer is a fake LinkSocks API: /getLinkSocks issues a tunnel
// and /renewLinkSocks extends that same tunnel's TTL in place (the URL and
// tokens stay unchanged, only the TTL window moves).
type linkSocksAPIServer struct {
	mu            sync.Mutex
	ttl           func(n int32) int
	issues        int32
	ttlWindows    int32
	renewAttempts int32
	expired       bool
	failRenew     bool
	renewCalls    []map[string]string
	activeTunnels int32
}

// newLinkSocksAPIServer starts a fake API server. ttl returns the TTL reported
// per TTL window; failRenew makes the first /renewLinkSocks call fail once
// with 503.
func newLinkSocksAPIServer(t *testing.T, ttl func(n int32) int, failRenew bool) (*httptest.Server, *linkSocksAPIServer) {
	t.Helper()
	fake := &linkSocksAPIServer{ttl: ttl, failRenew: failRenew}
	server := httptest.NewServer(http.HandlerFunc(fake.handle))
	t.Cleanup(server.Close)
	return server, fake
}

func (f *linkSocksAPIServer) handle(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/getLinkSocks":
		f.mu.Lock()
		defer f.mu.Unlock()
		f.issues++
		f.ttlWindows++
		f.activeTunnels = f.issues
		n := f.issues
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"url":"ws://relay-%d.test","token":"token-%d","connector_token":"connector-%d","ttl":%d}`,
			n, n, n, f.ttl(f.ttlWindows))
	case "/renewLinkSocks":
		f.mu.Lock()
		defer f.mu.Unlock()
		var payload map[string]string
		_ = json.NewDecoder(r.Body).Decode(&payload)
		f.renewCalls = append(f.renewCalls, payload)

		f.renewAttempts++
		if f.failRenew && f.renewAttempts == 1 {
			http.Error(w, "service busy", http.StatusServiceUnavailable)
			return
		}
		if f.expired || payload["url"] == "" || payload["token"] == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusGone)
			fmt.Fprint(w, `{"detail":"LinkSocks credential expired"}`)
			return
		}
		f.ttlWindows++
		w.Header().Set("Content-Type", "application/json")
		// In-place renewal: same url / token / connector_token, new TTL only.
		fmt.Fprintf(w, `{"url":%q,"token":%q,"connector_token":%q,"ttl":%d}`,
			payload["url"], payload["token"], payload["connector_token"], f.ttl(f.ttlWindows))
	default:
		http.NotFound(w, r)
	}
}

func (f *linkSocksAPIServer) issued() int32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.issues
}

func (f *linkSocksAPIServer) renewCallsCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.renewCalls)
}

func (f *linkSocksAPIServer) successfulRenews() int32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ttlWindows - 1
}

func (f *linkSocksAPIServer) lastRenew() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.renewCalls) == 0 {
		return nil
	}
	return f.renewCalls[len(f.renewCalls)-1]
}

func newTestLinkSocksManager(apiBase string) *LinkSocksManager {
	return NewLinkSocksManager(apiBase, "test-key", &http.Client{Timeout: 5 * time.Second}, "")
}

func waitFor(t *testing.T, timeout time.Duration, description string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", description)
}

func TestLinkSocksConfigParsesTTL(t *testing.T) {
	var config LinkSocksConfig
	if err := json.Unmarshal([]byte(`{"url":"ws://relay.test","token":"t","connector_token":"c","ttl":1800}`), &config); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if config.TTL != 1800 {
		t.Errorf("TTL = %d, want 1800", config.TTL)
	}

	var withoutTTL LinkSocksConfig
	if err := json.Unmarshal([]byte(`{"url":"ws://relay.test","token":"t"}`), &withoutTTL); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if withoutTTL.TTL != 0 {
		t.Errorf("TTL = %d without ttl in the response, want 0", withoutTTL.TTL)
	}
}

func TestLinkSocksRenewsInPlaceBeforeTokenTTL(t *testing.T) {
	server, api := newLinkSocksAPIServer(t, func(n int32) int {
		if n == 1 {
			return 1 // one second; the renewal must fire after 90% of the TTL
		}
		return 0 // no expiry reported after the renewal, so the loop stops
	}, false)

	capture := captureProviders(t)
	manager := newTestLinkSocksManager(server.URL)
	if err := manager.Connect(); err != nil {
		t.Fatalf("Connect() error: %v", err)
	}
	defer manager.Close()

	if got := manager.GetConnectorToken(); got != "connector-1" {
		t.Fatalf("initial connector token = %q, want connector-1", got)
	}

	// Nothing may renew before 90% of the TTL has passed.
	time.Sleep(400 * time.Millisecond)
	if got := api.renewCallsCount(); got != 0 {
		t.Fatalf("renewals during the first 40%% of the TTL = %d, want 0", got)
	}

	waitFor(t, 5*time.Second, "tunnel renewal", func() bool {
		return api.successfulRenews() == 1
	})

	// In-place renewal keeps the same tunnel, tokens and client.
	if got := manager.GetConnectorToken(); got != "connector-1" {
		t.Errorf("connector token = %q after renewal, want connector-1", got)
	}
	if got := manager.GetWsURL(); got != "ws://relay-1.test" {
		t.Errorf("GetWsURL() = %q after renewal, want ws://relay-1.test", got)
	}
	if got := api.issued(); got != 1 {
		t.Errorf("issued tunnels = %d, want 1 (renewal must not allocate a new tunnel)", got)
	}
	renewPayload := api.lastRenew()
	if renewPayload["url"] != "ws://relay-1.test" || renewPayload["token"] != "token-1" {
		t.Errorf("renew payload = %v, want the existing credential", renewPayload)
	}

	providers := capture.snapshot()
	if len(providers) != 1 {
		t.Fatalf("providers created = %d, want 1 (client must not be rebuilt)", len(providers))
	}
	if providers[0].isClosed() {
		t.Error("provider was closed by an in-place renewal")
	}
}

func TestLinkSocksRenewalRetriesAfterFailure(t *testing.T) {
	server, api := newLinkSocksAPIServer(t, func(n int32) int {
		if n == 1 {
			return 1
		}
		return 0
	}, true)

	_ = captureProviders(t)
	manager := newTestLinkSocksManager(server.URL)
	if err := manager.Connect(); err != nil {
		t.Fatalf("Connect() error: %v", err)
	}
	defer manager.Close()

	// The first renewal call is answered 503; the retry must succeed in place.
	waitFor(t, 8*time.Second, "renewal retry", func() bool {
		return api.successfulRenews() == 1
	})
	if got := api.renewCallsCount(); got != 2 {
		t.Errorf("renewal calls = %d, want 2 (failed attempt + retry)", got)
	}
	if got := manager.GetConnectorToken(); got != "connector-1" {
		t.Errorf("connector token = %q, want connector-1 after in-place renewal", got)
	}
}

func TestLinkSocksRenewalFallsBackWhenCredentialExpired(t *testing.T) {
	server, api := newLinkSocksAPIServer(t, func(n int32) int {
		if n == 1 {
			return 1
		}
		return 0
	}, false)
	api.expired = true

	capture := captureProviders(t)
	manager := newTestLinkSocksManager(server.URL)
	if err := manager.Connect(); err != nil {
		t.Fatalf("Connect() error: %v", err)
	}
	defer manager.Close()

	// 410 means the old tunnel is gone: the manager falls back to
	// /getLinkSocks and swaps in a client for the new tunnel.
	waitFor(t, 5*time.Second, "fallback to getLinkSocks", func() bool {
		return manager.GetConnectorToken() == "connector-2"
	})
	if got := api.issued(); got != 2 {
		t.Errorf("issued tunnels = %d, want 2", got)
	}
	if got := manager.GetWsURL(); got != "ws://relay-2.test" {
		t.Errorf("GetWsURL() = %q after fallback, want ws://relay-2.test", got)
	}

	providers := capture.snapshot()
	if len(providers) < 2 {
		t.Fatalf("providers created = %d, want at least 2", len(providers))
	}
	waitFor(t, 2*time.Second, "old provider closed", func() bool {
		return providers[0].isClosed()
	})
}

func TestLinkSocksKeepsTunnelWithoutTTL(t *testing.T) {
	server, api := newLinkSocksAPIServer(t, func(int32) int { return 0 }, false)

	_ = captureProviders(t)
	manager := newTestLinkSocksManager(server.URL)
	if err := manager.Connect(); err != nil {
		t.Fatalf("Connect() error: %v", err)
	}
	defer manager.Close()

	time.Sleep(1200 * time.Millisecond)
	if got := api.issued(); got != 1 {
		t.Errorf("issued tunnels = %d without a reported TTL, want 1", got)
	}
	if got := api.renewCallsCount(); got != 0 {
		t.Errorf("renewals = %d without a reported TTL, want 0", got)
	}
	if got := manager.GetConnectorToken(); got != "connector-1" {
		t.Errorf("connector token = %q, want connector-1", got)
	}
}

func TestLinkSocksCloseStopsRenewal(t *testing.T) {
	server, api := newLinkSocksAPIServer(t, func(int32) int { return 1 }, false)

	capture := captureProviders(t)
	manager := newTestLinkSocksManager(server.URL)
	if err := manager.Connect(); err != nil {
		t.Fatalf("Connect() error: %v", err)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}

	time.Sleep(1200 * time.Millisecond)
	if got := api.issued(); got != 1 {
		t.Errorf("issued tunnels after close = %d, want 1", got)
	}
	if got := api.renewCallsCount(); got != 0 {
		t.Errorf("renewals after close = %d, want 0", got)
	}

	providers := capture.snapshot()
	if len(providers) != 1 {
		t.Fatalf("providers created = %d, want 1", len(providers))
	}
	if !providers[0].isClosed() {
		t.Error("provider still open after close")
	}
}

// TestLinkSocksCloseCancelsPendingConnect ensures Close does not wait out the
// connect timeout when a renewal is still establishing its client.
func TestLinkSocksCloseCancelsPendingConnect(t *testing.T) {
	var created atomic.Int32

	original := newLinkSocksProvider
	newLinkSocksProvider = func(token string, opt *linksocks.ClientOption) linkSocksProvider {
		if created.Add(1) == 1 {
			return newFakeProvider(token)
		}
		// A provider that never becomes connected while its context is alive.
		return &blockingProvider{}
	}
	t.Cleanup(func() { newLinkSocksProvider = original })

	server, api := newLinkSocksAPIServer(t, func(int32) int { return 1 }, false)
	api.expired = true // force the 410 fallback path that rebuilds the client

	manager := newTestLinkSocksManager(server.URL)
	if err := manager.Connect(); err != nil {
		t.Fatalf("Connect() error: %v", err)
	}

	// Wait until the renewal has started connecting the second provider.
	waitFor(t, 3*time.Second, "renewal attempt", func() bool {
		return created.Load() >= 2
	})

	start := time.Now()
	if err := manager.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("Close() took %s, want it to cancel the pending connect promptly", elapsed)
	}
}

// blockingProvider never reports itself connected while its context is alive.
type blockingProvider struct{}

func (p *blockingProvider) Connect(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func (p *blockingProvider) Close()                     {}
func (p *blockingProvider) Connected() <-chan struct{} { return make(chan struct{}) }

// TestLinkSocksReconnectAfterCloseUsesFreshConfig ensures a closed manager
// fetches a new configuration instead of reusing the expired token.
func TestLinkSocksReconnectAfterCloseUsesFreshConfig(t *testing.T) {
	server, api := newLinkSocksAPIServer(t, func(int32) int { return 0 }, false)

	_ = captureProviders(t)
	manager := newTestLinkSocksManager(server.URL)
	if err := manager.Connect(); err != nil {
		t.Fatalf("Connect() error: %v", err)
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
	if err := manager.Connect(); err != nil {
		t.Fatalf("second Connect() error: %v", err)
	}
	defer manager.Close()

	if got := api.issued(); got != 2 {
		t.Errorf("issued tunnels = %d, want 2 (a closed manager must not reuse its token)", got)
	}
	if got := manager.GetConnectorToken(); got != "connector-2" {
		t.Errorf("connector token = %q, want connector-2", got)
	}
}
