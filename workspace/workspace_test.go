package workspace

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/uc-cdis/workspace-proxy/kubernetes"
)

// hatcheryAnnotation renders the getambassador.io/config template Hatchery
// writes on workspace Services (hatchery pods.go ambassadorYaml and
// localAmbassadorYaml).
func hatcheryAnnotation(service, useTLS string) string {
	return fmt.Sprintf(`---
apiVersion: ambassador/v1
kind:  Mapping
name:  h-user-40example-2eorg-mapping
prefix: /
headers:
  remote_user: user@example.org
service: %s
bypass_auth: true
timeout_ms: 300000
use_websocket: true
rewrite: /lw-workspace/proxy/
tls: %s
`, service, useTLS)
}

func TestUpstreamFromAmbassadorConfig(t *testing.T) {
	tests := []struct {
		name       string
		annotation string
		want       string
		wantOK     bool
		wantErr    bool
	}{
		{
			name:       "local pod",
			annotation: hatcheryAnnotation("h-user-40example-2eorg-s.jupyter-pods.svc.cluster.local:80", "false"),
			want:       "http://h-user-40example-2eorg-s.jupyter-pods.svc.cluster.local:80",
			wantOK:     true,
		},
		{
			name:       "ECS internal ALB",
			annotation: hatcheryAnnotation("internal-h-user-s-123.us-east-1.elb.amazonaws.com:80", "false"),
			want:       "http://internal-h-user-s-123.us-east-1.elb.amazonaws.com:80",
			wantOK:     true,
		},
		{
			name:       "external node NodePort",
			annotation: hatcheryAnnotation("10.0.12.34:31234", "false"),
			want:       "http://10.0.12.34:31234",
			wantOK:     true,
		},
		{
			name:       "tls true uses https",
			annotation: hatcheryAnnotation("internal-alb.example.com:443", "true"),
			want:       "https://internal-alb.example.com:443",
			wantOK:     true,
		},
		{
			name:       "empty tls uses http",
			annotation: hatcheryAnnotation("internal-alb.example.com:80", ""),
			want:       "http://internal-alb.example.com:80",
			wantOK:     true,
		},
		{
			name:       "CRLF line endings",
			annotation: "service: internal-alb.example.com:80\r\ntls: false\r\n",
			want:       "http://internal-alb.example.com:80",
			wantOK:     true,
		},
		{
			name:       "nested service key is ignored",
			annotation: "headers:\n  service: evil.example.com:80\n",
			wantOK:     false,
		},
		{name: "empty annotation", annotation: "", wantOK: false},
		{name: "missing port", annotation: hatcheryAnnotation("internal-alb.example.com", "false"), wantOK: false},
		{name: "non-numeric port", annotation: hatcheryAnnotation("internal-alb.example.com:http", "false"), wantOK: false},
		{name: "port out of range", annotation: hatcheryAnnotation("internal-alb.example.com:0", "false"), wantOK: false},
		{name: "empty host", annotation: hatcheryAnnotation(":80", "false"), wantOK: false},
		{name: "path in host", annotation: hatcheryAnnotation("evil.example.com/x:80", "false"), wantOK: false},
		{name: "userinfo in host", annotation: hatcheryAnnotation("user@evil.example.com:80", "false"), wantOK: false},
		{name: "space in host", annotation: hatcheryAnnotation("a b.example.com:80", "false"), wantOK: false},
		{name: "percent in host", annotation: hatcheryAnnotation("a%2Fb.example.com:80", "false"), wantOK: false},
		{name: "backslash in host", annotation: hatcheryAnnotation("a\\b.example.com:80", "false"), wantOK: false},
		{name: "signed port", annotation: hatcheryAnnotation("internal-alb.example.com:+80", "false"), wantOK: false},

		// TLS must never be silently downgraded to plain HTTP.
		{name: "tls true without service is an error", annotation: "tls: true\n", wantErr: true},
		{name: "tls true with invalid service is an error", annotation: hatcheryAnnotation("no-port", "true"), wantErr: true},
		{name: "tls true with bad host is an error", annotation: hatcheryAnnotation("a b.example.com:443", "true"), wantErr: true},
		{name: "tls yes is an error", annotation: hatcheryAnnotation("internal-alb.example.com:443", "yes"), wantErr: true},
		{name: "tls on is an error", annotation: hatcheryAnnotation("internal-alb.example.com:443", "on"), wantErr: true},
		{name: "tls 1 is an error", annotation: hatcheryAnnotation("internal-alb.example.com:443", "1"), wantErr: true},
		{name: "quoted tls is an error", annotation: hatcheryAnnotation("internal-alb.example.com:443", `"true"`), wantErr: true},
		{name: "unrecognized tls errors even without service", annotation: "tls: yes\n", wantErr: true},
		{
			name:       "tls TRUE is accepted",
			annotation: hatcheryAnnotation("internal-alb.example.com:443", "TRUE"),
			want:       "https://internal-alb.example.com:443",
			wantOK:     true,
		},
		{
			name:       "later tls false does not downgrade",
			annotation: "service: internal-alb.example.com:443\ntls: true\ntls: false\n",
			want:       "https://internal-alb.example.com:443",
			wantOK:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok, err := upstreamFromAmbassadorConfig(tt.annotation)
			if (err != nil) != tt.wantErr {
				t.Fatalf("upstreamFromAmbassadorConfig() error = %v, wantErr %v", err, tt.wantErr)
			}
			if ok != tt.wantOK || got != tt.want {
				t.Fatalf("upstreamFromAmbassadorConfig() = (%q, %v), want (%q, %v)", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestUpstreamForService(t *testing.T) {
	tests := []struct {
		name    string
		service kubernetes.K8sService
		want    string
		wantErr error
	}{
		{
			name: "ECS annotation routes to ALB",
			service: kubernetes.K8sService{
				Name:      "h-user-40example-2eorg-s",
				Namespace: "jupyter-pods",
				Port:      80,
				Annotations: map[string]string{
					ambassadorConfigAnnotation: hatcheryAnnotation("internal-alb.example.com:80", "false"),
				},
			},
			want: "http://internal-alb.example.com:80",
		},
		{
			name: "no annotation falls back to cluster DNS",
			service: kubernetes.K8sService{
				Name:      "h-user-40example-2eorg-s",
				Namespace: "jupyter-pods",
				Port:      8888,
			},
			want: "http://h-user-40example-2eorg-s.jupyter-pods.svc.cluster.local:8888",
		},
		{
			name: "invalid annotation falls back to cluster DNS",
			service: kubernetes.K8sService{
				Name:      "h-user-40example-2eorg-s",
				Namespace: "jupyter-pods",
				Port:      80,
				Annotations: map[string]string{
					ambassadorConfigAnnotation: hatcheryAnnotation("no-port", "false"),
				},
			},
			want: "http://h-user-40example-2eorg-s.jupyter-pods.svc.cluster.local:80",
		},
		{
			name: "tls true with invalid annotation does not fall back to http",
			service: kubernetes.K8sService{
				Name:      "h-user-40example-2eorg-s",
				Namespace: "jupyter-pods",
				Port:      80,
				Annotations: map[string]string{
					ambassadorConfigAnnotation: hatcheryAnnotation("no-port", "true"),
				},
			},
			wantErr: errTLSWithoutTarget,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := upstreamForService(tt.service)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("upstreamForService() error = %v, want %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("upstreamForService() = %q, want %q", got, tt.want)
			}
		})
	}
}

// Errors from upstreamForService are logged, so they must not contain the
// Service name, which is derived from the username.
func TestUpstreamForServiceErrorOmitsServiceName(t *testing.T) {
	for _, annotation := range []string{
		hatcheryAnnotation("no-port", "true"),
		hatcheryAnnotation("internal-alb.example.com:443", "yes"),
	} {
		_, err := upstreamForService(kubernetes.K8sService{
			Name:        "h-user-40example-2eorg-s",
			Namespace:   "jupyter-pods",
			Port:        80,
			Annotations: map[string]string{ambassadorConfigAnnotation: annotation},
		})
		if err == nil {
			t.Fatalf("upstreamForService() error = nil, want an error for %q", annotation)
		}
		if strings.Contains(err.Error(), "h-user") || strings.Contains(err.Error(), "example-2eorg") {
			t.Fatalf("error %q contains the username-derived Service name", err)
		}
	}
}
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
	hits      int
}

func newUpstream(t *testing.T, body []byte, gzipped bool) *upstream {
	t.Helper()
	u := &upstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.gotAccept, u.gotEnc, u.gotPath = r.Header.Get("Accept"), r.Header.Get("Accept-Encoding"), r.URL.Path
		u.hits++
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

// requests returns how many requests reached the upstream.
func (u *upstream) requests() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hits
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
	return newHandlerWithBlocked(t, u, disabled, nil)
}

// newHandlerWithBlocked is newHandler with blockedPathPrefixes configured.
func newHandlerWithBlocked(t *testing.T, u *upstream, disabled, blocked []string) http.Handler {
	t.Helper()

	arborist := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("REMOTE_USER", testUser)
	}))
	t.Cleanup(arborist.Close)
	identity.Configure(identity.NewAuthorizer(arborist.URL, "/workspace", "access", "jupyterhub"))

	upstreamCache.Store(testUser, &upstreamEntry{upstream: u.srv.URL, expires: time.Now().Add(time.Hour)})
	t.Cleanup(func() { upstreamCache.Delete(testUser) })

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := NewHTTPClientProxy(logger, nil, "jupyter-pods", disabled, blocked)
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

// TestProxyHandlerBlocksConfiguredPaths verifies requests under a blocked path
// prefix get a 403 and never reach the workspace, whatever the method or how
// the path is spelled.
//
// Why: hiding the Export menu (disabling the notebook-extension:export plugin)
// leaves the server-side /nbconvert/<format>/<file> endpoint, which returns the
// notebook as an attachment, reachable by URL. Blocking it here is what makes
// that restriction hold. The spellings cover un-stripped nginx prefixes, dot
// segments, doubled slashes and percent-encoding, because the check must not be
// bypassable by re-spelling the path; it may over-block, never under-block.
func TestProxyHandlerBlocksConfiguredPaths(t *testing.T) {
	tests := []struct {
		name, method, path string
	}{
		{"export download", http.MethodGet, "/nbconvert/html/test.ipynb?download=true"},
		{"exact prefix", http.MethodGet, "/nbconvert"},
		{"trailing slash", http.MethodGet, "/nbconvert/"},
		{"nginx prefix not stripped", http.MethodGet, "/lw-workspace/proxy/nbconvert/html/test.ipynb"},
		{"dot segments", http.MethodGet, "/lab/../nbconvert/html/test.ipynb"},
		{"dot segments after prefix", http.MethodGet, "/lw-workspace/proxy/../nbconvert/html/test.ipynb"},
		{"dot segments into prefix", http.MethodGet, "/lab/../lw-workspace/proxy/nbconvert/html/test.ipynb"},
		{"doubled slash", http.MethodGet, "//nbconvert/html/test.ipynb"},
		{"percent-encoded", http.MethodGet, "/%6Ebconvert/html/test.ipynb"},
		{"POST", http.MethodPost, "/nbconvert/html/test.ipynb"},
		{"HEAD", http.MethodHead, "/nbconvert/html/test.ipynb"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u := newUpstream(t, labFixture(t), false)
			h := newHandlerWithBlocked(t, u, nil, []string{"/nbconvert"})

			rec := do(h, tc.method, tc.path, map[string]string{"Accept": "*/*"})
			if rec.Code != http.StatusForbidden {
				t.Errorf("status = %d, want 403", rec.Code)
			}
			if n := u.requests(); n != 0 {
				t.Errorf("upstream received %d request(s), want 0", n)
			}
		})
	}
}

// TestProxyHandlerOnlyBlocksWholePathSegments verifies unrelated paths still
// reach the workspace when a prefix is blocked.
//
// Why: "/nbconvert" must not match "/nbconvertish" or "/lab/nbconvert", and the
// format-list API the UI reads (/api/nbconvert) is a different path that must
// keep working. Over-blocking would break notebooks and files that merely have
// a similar name.
func TestProxyHandlerOnlyBlocksWholePathSegments(t *testing.T) {
	for _, path := range []string{"/nbconvertish/html/x", "/lab/nbconvert/x", "/api/nbconvert", "/api/nbconvert/", "/files/nbconvert/x.txt", "/lab"} {
		t.Run(path, func(t *testing.T) {
			u := newUpstream(t, labFixture(t), false)
			h := newHandlerWithBlocked(t, u, nil, []string{"/nbconvert"})

			rec := do(h, http.MethodGet, path, map[string]string{"Accept": "*/*"})
			if rec.Code != http.StatusOK {
				t.Errorf("status = %d, want 200", rec.Code)
			}
			if n := u.requests(); n != 1 {
				t.Errorf("upstream received %d request(s), want 1", n)
			}
		})
	}
}

// TestProxyHandlerNormalizesBlockedPrefixes verifies how prefixes written
// loosely in config are interpreted, and that an entry that would match every
// request is ignored.
//
// Why: the list comes from gitops values. "nbconvert", "/nbconvert/" and
// "/nbconvert" must all mean the same thing, and a stray "/" or empty entry
// must not turn into a rule that blocks the whole workspace.
func TestProxyHandlerNormalizesBlockedPrefixes(t *testing.T) {
	for _, prefix := range []string{"nbconvert", "/nbconvert/", "//nbconvert//", "/nbconvert"} {
		t.Run("blocks with "+prefix, func(t *testing.T) {
			u := newUpstream(t, labFixture(t), false)
			h := newHandlerWithBlocked(t, u, nil, []string{prefix})
			if rec := do(h, http.MethodGet, "/nbconvert/html/x.ipynb", nil); rec.Code != http.StatusForbidden {
				t.Errorf("status = %d, want 403", rec.Code)
			}
		})
	}
	for _, prefix := range []string{"/", "", "//", "/."} {
		t.Run("ignores "+prefix, func(t *testing.T) {
			u := newUpstream(t, labFixture(t), false)
			h := newHandlerWithBlocked(t, u, nil, []string{prefix})
			for _, path := range []string{"/", "/lab"} {
				if rec := do(h, http.MethodGet, path, map[string]string{"Accept": "*/*"}); rec.Code != http.StatusOK {
					t.Errorf("GET %s: status = %d, want 200 (a root prefix must not block everything)", path, rec.Code)
				}
			}
		})
	}
}

// TestProxyHandlerBlocksNothingByDefault verifies /nbconvert/ is proxied as
// before when no blocked prefixes are configured.
//
// Why: the feature ships off. Deploying the new image must not change any
// workspace until a commons opts in from its gitops values.
func TestProxyHandlerBlocksNothingByDefault(t *testing.T) {
	u := newUpstream(t, labFixture(t), false)
	h := newHandler(t, u, nil)

	rec := do(h, http.MethodGet, "/nbconvert/html/test.ipynb", map[string]string{"Accept": "*/*"})
	if rec.Code != http.StatusOK || u.requests() != 1 {
		t.Errorf("status = %d, upstream requests = %d; want 200 and 1", rec.Code, u.requests())
	}
}

// TestProxyHandlerBlocksBeforeResolvingTheWorkspace verifies a blocked path
// gets 403 even when the user's workspace is not running.
//
// Why: the policy decision must not depend on workspace state. If the check ran
// after the workspace lookup, a stopped workspace would answer 502 for blocked
// paths, and the lookup (a Kubernetes API call) would be wasted on a request
// that is always refused.
func TestProxyHandlerBlocksBeforeResolvingTheWorkspace(t *testing.T) {
	u := newUpstream(t, labFixture(t), false)
	h := newHandlerWithBlocked(t, u, nil, []string{"/nbconvert"})
	u.srv.Close()

	rec := do(h, http.MethodGet, "/nbconvert/html/test.ipynb", nil)
	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rec.Code)
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
