package workspace

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uc-cdis/workspace-proxy/internal/identity"
)

const (
	testUser            = "testuser@example.com"
	docManagerDownload  = "@jupyterlab/docmanager-extension:download"
	fileBrowserDownload = "@jupyterlab/filebrowser-extension:download"
)

var (
	downloadIDs = []string{docManagerDownload, fileBrowserDownload}
	configTagRE = regexp.MustCompile(`(?s)<script id="jupyter-config-data"[^>]*>(.*?)</script>`)
)

// labFixture is the index page of a stock JupyterLab server; it is shared with
// the proxy package's tests.
func labFixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../proxy/testdata/lab_index.html")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	return b
}

func disabledIn(t *testing.T, html []byte) []string {
	t.Helper()
	m := configTagRE.FindSubmatch(html)
	if m == nil {
		t.Fatalf("no jupyter-config-data tag in response")
	}
	var cfg struct {
		Disabled []string `json:"disabledExtensions"`
	}
	if err := json.Unmarshal(m[1], &cfg); err != nil {
		t.Fatalf("decoding page config: %v", err)
	}
	return cfg.Disabled
}

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	return out
}

// upstream stands in for the Jupyter server in the user's workspace. It serves
// body for every path and records the Accept-Encoding header it was sent.
type upstream struct {
	srv       *httptest.Server
	mu        sync.Mutex
	gotAccept string
	gotEnc    string
	gotPath   string
}

func newUpstream(t *testing.T, body []byte, gzipped bool) *upstream {
	t.Helper()
	u := &upstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.gotAccept, u.gotEnc, u.gotPath = r.Header.Get("Accept"), r.Header.Get("Accept-Encoding"), r.URL.Path
		u.mu.Unlock()

		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		w.Header().Set("Etag", `"upstream-etag"`)
		out := body
		if gzipped && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			_, _ = zw.Write(body)
			_ = zw.Close()
			out = buf.Bytes()
			w.Header().Set("Content-Encoding", "gzip")
		}
		_, _ = w.Write(out)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) sawEncoding() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.gotEnc
}

// newHandler builds the authenticated workspace handler (identity.Require in
// front of ProxyHandler, as in main.go) for testUser, whose workspace is u.
// A fake arborist authorizes every bearer token as testUser.
func newHandler(t *testing.T, u *upstream, disabled []string) http.Handler {
	t.Helper()

	arborist := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("REMOTE_USER", testUser)
	}))
	t.Cleanup(arborist.Close)
	identity.Configure(identity.NewAuthorizer(arborist.URL, "/workspace", "access", "jupyterhub"))

	upstreamCache.Store(testUser, &upstreamEntry{upstream: u.srv.URL, expires: time.Now().Add(time.Hour)})
	t.Cleanup(func() { upstreamCache.Delete(testUser) })

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := NewHTTPClientProxy(logger, nil, "jupyter-pods", disabled)
	return identity.Require(http.HandlerFunc(server.ProxyHandler))
}

func do(h http.Handler, method, path string, header map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer test-token")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

const browserAccept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"

// TestProxyHandlerDisablesExtensionsOnPageLoads verifies that browser page
// loads of JupyterLab (/lab, /lab/..., /doc/...) come back with the configured
// plugins disabled.
//
// Why: this is the behavior the change exists for. The nginx rule for
// /api/workspace-assets/remote/lab sends page loads straight here, so this
// handler is the only place left to apply the download blocking.
func TestProxyHandlerDisablesExtensionsOnPageLoads(t *testing.T) {
	fixture := labFixture(t)
	for _, path := range []string{"/lab", "/lab/", "/lab/tree/work/notebook.ipynb", "/lab/workspaces/auto-x/tree/a.ipynb?reset", "/doc/tree/notebook.ipynb", "/lw-workspace/proxy/lab"} {
		t.Run(path, func(t *testing.T) {
			u := newUpstream(t, fixture, false)
			h := newHandler(t, u, downloadIDs)

			rec := do(h, http.MethodGet, path, map[string]string{"Accept": browserAccept})
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if got := disabledIn(t, rec.Body.Bytes()); !reflect.DeepEqual(got, downloadIDs) {
				t.Errorf("disabledExtensions = %v, want %v", got, downloadIDs)
			}
			if cl := rec.Header().Get("Content-Length"); cl != "" && cl != itoa(rec.Body.Len()) {
				t.Errorf("Content-Length = %s, body is %d bytes", cl, rec.Body.Len())
			}
		})
	}
}

// TestProxyHandlerLeavesOtherRequestsAlone verifies the rewrite is limited to
// GET page loads under /lab and /doc.
//
// Why: API calls, static bundles and user files share this handler. The
// upstream here returns the real JupyterLab HTML for every path so the test
// proves the request gate, not just the response content-type check. Rewriting
// (and buffering) a user's own .html file or an XHR response would be a bug,
// and "/lab" must match as a path segment, not as a string prefix ("/labrador").
func TestProxyHandlerLeavesOtherRequestsAlone(t *testing.T) {
	fixture := labFixture(t)
	tests := []struct {
		name, method, path string
		accept             string
	}{
		{"script or fetch (Accept */*)", http.MethodGet, "/lab", "*/*"},
		{"XHR (Accept json)", http.MethodGet, "/lab/api/settings", "application/json"},
		{"user html file", http.MethodGet, "/files/report.html", browserAccept},
		{"api path", http.MethodGet, "/api/contents/report.html", browserAccept},
		{"segment prefix /labrador", http.MethodGet, "/labrador", browserAccept},
		{"segment prefix /docs", http.MethodGet, "/docs/index.html", browserAccept},
		{"POST page", http.MethodPost, "/lab", browserAccept},
		{"HEAD page", http.MethodHead, "/lab", browserAccept},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u := newUpstream(t, fixture, false)
			h := newHandler(t, u, downloadIDs)

			rec := do(h, tc.method, tc.path, map[string]string{"Accept": tc.accept})
			if tc.method == http.MethodHead {
				return // no body to compare; reaching here without a panic is the check
			}
			if !bytes.Equal(rec.Body.Bytes(), fixture) {
				t.Errorf("response body was modified for %s %s", tc.method, tc.path)
			}
		})
	}
}

// TestProxyHandlerRewritesDecodedGzipPages verifies page loads still work when
// the workspace compresses its HTML and the browser accepts gzip or brotli.
//
// Why: the rewrite needs a plain body. For page loads the handler drops the
// browser's Accept-Encoding so Go's transport negotiates gzip itself and
// decodes it; brotli must never reach the upstream, because the hook cannot
// read it. The result has to be correct, decoded HTML, not a corrupt or
// double-encoded body.
func TestProxyHandlerRewritesDecodedGzipPages(t *testing.T) {
	u := newUpstream(t, labFixture(t), true)
	h := newHandler(t, u, downloadIDs)

	rec := do(h, http.MethodGet, "/lab", map[string]string{"Accept": browserAccept, "Accept-Encoding": "gzip, deflate, br"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if enc := rec.Header().Get("Content-Encoding"); enc != "" {
		t.Errorf("Content-Encoding = %q, want a decoded body", enc)
	}
	if got := disabledIn(t, rec.Body.Bytes()); !reflect.DeepEqual(got, downloadIDs) {
		t.Errorf("disabledExtensions = %v, want %v", got, downloadIDs)
	}
	if enc := u.sawEncoding(); strings.Contains(enc, "br") || strings.Contains(enc, "deflate") {
		t.Errorf("upstream was offered Accept-Encoding %q; only gzip may be offered for rewritten pages", enc)
	}
}

// TestProxyHandlerKeepsCompressionForOtherRequests verifies requests that are
// not rewritten keep the browser's Accept-Encoding and the upstream's
// compression.
//
// Why: JupyterLab's JavaScript bundles are large. Dropping compression for
// everything under /lab to make the HTML rewrite work would slow every
// workspace load.
func TestProxyHandlerKeepsCompressionForOtherRequests(t *testing.T) {
	fixture := labFixture(t)
	u := newUpstream(t, fixture, true)
	h := newHandler(t, u, downloadIDs)

	rec := do(h, http.MethodGet, "/lab/extensions/bundle.js", map[string]string{"Accept": "*/*", "Accept-Encoding": "gzip, br"})
	if got := u.sawEncoding(); got != "gzip, br" {
		t.Errorf("upstream Accept-Encoding = %q, want the browser's value unchanged", got)
	}
	if enc := rec.Header().Get("Content-Encoding"); enc != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip passed through", enc)
	}
	if !bytes.Equal(gunzip(t, rec.Body.Bytes()), fixture) {
		t.Errorf("body was altered")
	}
}

// TestProxyHandlerWithoutConfiguredExtensionsIsTransparent verifies that with
// no extensions configured (the default) page loads are proxied exactly as
// before: same bytes, same validators, browser's Accept-Encoding untouched.
//
// Why: the feature ships off by default and is enabled per commons from gitops
// values. Merely deploying the new proxy image must not change any workspace.
func TestProxyHandlerWithoutConfiguredExtensionsIsTransparent(t *testing.T) {
	fixture := labFixture(t)
	u := newUpstream(t, fixture, true)
	h := newHandler(t, u, nil)

	rec := do(h, http.MethodGet, "/lab", map[string]string{"Accept": browserAccept, "Accept-Encoding": "gzip, br"})
	if got := u.sawEncoding(); got != "gzip, br" {
		t.Errorf("upstream Accept-Encoding = %q, want the browser's value unchanged", got)
	}
	if rec.Header().Get("Content-Encoding") != "gzip" || !bytes.Equal(gunzip(t, rec.Body.Bytes()), fixture) {
		t.Errorf("response was not passed through unchanged")
	}
	if rec.Header().Get("Etag") != `"upstream-etag"` {
		t.Errorf("Etag = %q, want the upstream's", rec.Header().Get("Etag"))
	}
}

// TestProxyHandlerFailsOpenOnUnparseablePage verifies a page whose config the
// rewrite cannot understand is served as-is with a 200.
//
// Why: the hook runs on every page load. A JupyterLab upgrade that changes the
// page template must degrade to "download blocking is not applied", not to an
// outage of every workspace.
func TestProxyHandlerFailsOpenOnUnparseablePage(t *testing.T) {
	page := []byte(`<html><head><script id="jupyter-config-data" type="application/json">{broken</script></head></html>`)
	u := newUpstream(t, page, false)
	h := newHandler(t, u, downloadIDs)

	rec := do(h, http.MethodGet, "/lab", map[string]string{"Accept": browserAccept})
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), page) {
		t.Errorf("status = %d, body changed = %v; want 200 and the original body", rec.Code, !bytes.Equal(rec.Body.Bytes(), page))
	}
}

// TestProxyHandlerUnreachableWorkspaceEvictsCache characterizes the existing
// behavior the hook must not disturb: a dead upstream gives a 502 and drops the
// cached upstream so the next request re-resolves it.
//
// Why: the response hook is wired into the same ReverseProxy as the error
// handler. A regression there would leave users pinned to a stale pod address.
func TestProxyHandlerUnreachableWorkspaceEvictsCache(t *testing.T) {
	u := newUpstream(t, labFixture(t), false)
	h := newHandler(t, u, downloadIDs)
	u.srv.Close()

	rec := do(h, http.MethodGet, "/lab", map[string]string{"Accept": browserAccept})
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", rec.Code)
	}
	if _, cached := upstreamCache.Load(testUser); cached {
		t.Errorf("upstream cache entry was not evicted after a 502")
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
