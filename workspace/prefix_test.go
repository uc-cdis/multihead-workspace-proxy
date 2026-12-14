package workspace

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func (u *upstream) sawPath() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.gotPath
}

// setPrefix replaces the cached path prefix of testUser's workspace, the way a
// Service whose Hatchery "path-rewrite" differs from JupyterLab's would.
func setPrefix(u *upstream, prefix string) {
	upstreamCache.Store(testUser, &upstreamEntry{upstream: u.srv.URL, prefix: prefix, expires: time.Now().Add(time.Hour)})
}

func TestEnsureUpstreamPrefix(t *testing.T) {
	tests := []struct {
		name, path, prefix, want string
	}{
		{"jupyter adds prefix", "/lab", "/lw-workspace/proxy", "/lw-workspace/proxy/lab"},
		{"jupyter root", "/", "/lw-workspace/proxy", "/lw-workspace/proxy/"},
		{"jupyter empty path", "", "/lw-workspace/proxy", "/lw-workspace/proxy"},
		{"jupyter already prefixed", "/lw-workspace/proxy/lab", "/lw-workspace/proxy", "/lw-workspace/proxy/lab"},
		{"jupyter exactly the prefix", "/lw-workspace/proxy", "/lw-workspace/proxy", "/lw-workspace/proxy"},
		{"jupyter sibling is not the prefix", "/lw-workspace/proxyfoo", "/lw-workspace/proxy", "/lw-workspace/proxy/lw-workspace/proxyfoo"},
		{"root-served passes through", "/auth-sign-in", "", "/auth-sign-in"},
		{"root-served root", "/", "", "/"},
		{"root-served empty path", "", "", "/"},
		{"root-served is not stripped or prefixed", "/lw-workspace/proxy/x", "", "/lw-workspace/proxy/x"},
		{"custom prefix", "/x", "/custom", "/custom/x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ensureUpstreamPrefix(tt.path, tt.prefix); got != tt.want {
				t.Errorf("ensureUpstreamPrefix(%q, %q) = %q, want %q", tt.path, tt.prefix, got, tt.want)
			}
		})
	}
}

// TestProxyHandlerRootServedWorkspaceGetsNoPrefix verifies a workspace whose
// Hatchery path-rewrite is "/" (RStudio) receives paths exactly as nginx sent
// them.
//
// Why: this is what makes RStudio work behind workspace-proxy. RStudio serves
// at "/" and 404s on /lw-workspace/proxy/..., so prefixing like JupyterLab got
// the IDE a 404 on every request, including the "/" the revproxy falls back to
// when "/lab" 404s.
func TestProxyHandlerRootServedWorkspaceGetsNoPrefix(t *testing.T) {
	for _, tc := range []struct{ request, want string }{
		{"/", "/"},
		{"/auth-sign-in", "/auth-sign-in"},
		{"/rpc/client_init?x=1", "/rpc/client_init"},
		{"/events/get_events", "/events/get_events"},
	} {
		t.Run(tc.request, func(t *testing.T) {
			u := newUpstream(t, []byte("rstudio"), false)
			h := newHandler(t, u, nil)
			setPrefix(u, "")

			rec := do(h, http.MethodGet, tc.request, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if got := u.sawPath(); got != tc.want {
				t.Errorf("upstream saw %q, want %q", got, tc.want)
			}
		})
	}
}

// TestProxyHandlerJupyterWorkspaceKeepsPrefix verifies JupyterLab workspaces
// are routed exactly as before the prefix became per-workspace.
//
// Why: JupyterLab runs with base_url=/lw-workspace/proxy/ and only answers
// under it, so this is the behavior that must not change for the existing
// notebooks.
func TestProxyHandlerJupyterWorkspaceKeepsPrefix(t *testing.T) {
	for _, tc := range []struct{ request, want string }{
		{"/lab", "/lw-workspace/proxy/lab"},
		{"/", "/lw-workspace/proxy/"},
		{"/api/kernels", "/lw-workspace/proxy/api/kernels"},
		{"/lw-workspace/proxy/lab", "/lw-workspace/proxy/lab"},
	} {
		t.Run(tc.request, func(t *testing.T) {
			u := newUpstream(t, []byte("jupyter"), false)
			h := newHandler(t, u, nil) // fixture default: the JupyterLab prefix

			if rec := do(h, http.MethodGet, tc.request, nil); rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if got := u.sawPath(); got != tc.want {
				t.Errorf("upstream saw %q, want %q", got, tc.want)
			}
		})
	}
}

// TestLookupWorkspaceDefaultsToJupyterPrefix verifies the prefix is the
// JupyterLab one when workspace-proxy is not talking to the Kubernetes API,
// and that it is cached with the upstream.
//
// Why: every workspace was JupyterLab before the prefix was read per
// workspace, so anything that cannot say otherwise must keep that behavior.
func TestLookupWorkspaceDefaultsToJupyterPrefix(t *testing.T) {
	const user = "nokube@example.com"
	t.Cleanup(func() { upstreamCache.Delete(user) })

	upstream, prefix, err := lookupWorkspace(context.Background(), nil, "jupyter-pods", user)
	if err != nil {
		t.Fatalf("lookupWorkspace: %v", err)
	}
	if prefix != upstreamPrefix {
		t.Errorf("prefix = %q, want %q", prefix, upstreamPrefix)
	}

	v, ok := upstreamCache.Load(user)
	if !ok {
		t.Fatal("workspace was not cached")
	}
	if got := v.(*upstreamEntry); got.upstream != upstream || got.prefix != prefix {
		t.Errorf("cached (%q, %q), want (%q, %q)", got.upstream, got.prefix, upstream, prefix)
	}
}
