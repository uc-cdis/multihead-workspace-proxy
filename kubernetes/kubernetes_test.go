package kubernetes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// hatcheryMapping reproduces the Ambassador mapping text Hatchery writes into
// the getambassador.io/config annotation of every workspace Service (see
// ambassadorYaml in hatchery's pods.go), with the given "path-rewrite".
func hatcheryMapping(rewrite string) string {
	return fmt.Sprintf(`---
apiVersion: ambassador/v1
kind:  Mapping
name:  %s
prefix: /
headers:
  remote_user: %s
service: %s.%s.svc.cluster.local:80
bypass_auth: true
timeout_ms: 300000
use_websocket: true
rewrite: %s
tls: false
`, "mapping-h-abc-s", "testuser@example.com", "h-abc-s", "jupyter-pods", rewrite)
}

// TestPathRewriteFromAmbassadorConfig verifies the prefix extracted from what
// Hatchery writes for each kind of workspace.
//
// Why: workspace-proxy used to prefix every upstream request with
// /lw-workspace/proxy, which is right for JupyterLab (base_url) and wrong for
// RStudio, which serves at "/" and answers 404 to any prefixed path. Hatchery's
// "path-rewrite" is the per-workspace statement of which one applies, so the
// two real values must come out as JupyterLab -> prefix, RStudio -> none.
func TestPathRewriteFromAmbassadorConfig(t *testing.T) {
	tests := []struct {
		name     string
		config   string
		wantPath string
		wantOK   bool
	}{
		{"JupyterLab path-rewrite", hatcheryMapping("/lw-workspace/proxy/"), "/lw-workspace/proxy", true},
		{"RStudio path-rewrite", hatcheryMapping("/"), "", true},
		{"no trailing slash", hatcheryMapping("/lw-workspace/proxy"), "/lw-workspace/proxy", true},
		{"single quoted", hatcheryMapping(`'/'`), "", true},
		{"double quoted", hatcheryMapping(`"/lw-workspace/proxy/"`), "/lw-workspace/proxy", true},
		{"annotation absent", "", "", false},
		{"no rewrite line", "---\nkind: Mapping\nprefix: /\n", "", false},
		{"empty value", hatcheryMapping(""), "", false},
		{"nested rewrite key is not the mapping's", "---\nheaders:\n  rewrite: /elsewhere/\n", "", false},
		{"relative path", hatcheryMapping("lw-workspace/proxy/"), "", false},
		{"absolute URL", hatcheryMapping("http://evil.example.com/"), "", false},
		{"query string", hatcheryMapping("/a?b=c"), "", false},
		{"fragment", hatcheryMapping("/a#b"), "", false},
		{"dot-dot segment", hatcheryMapping("/a/../b/"), "", false},
		{"dot segment", hatcheryMapping("/a/./b/"), "", false},
		{"empty segment", hatcheryMapping("/a//b/"), "", false},
		{"space in value", hatcheryMapping("/a b/"), "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := pathRewriteFromAmbassadorConfig(tt.config)
			if got != tt.wantPath || ok != tt.wantOK {
				t.Errorf("pathRewriteFromAmbassadorConfig() = (%q, %v), want (%q, %v)", got, ok, tt.wantPath, tt.wantOK)
			}
		})
	}
}

// fakeAPI serves one workspace Service the way the Kubernetes API returns it.
func fakeAPI(t *testing.T, annotations map[string]string) *Client {
	t.Helper()

	svc := map[string]any{
		"metadata": map[string]any{"name": "h-abc-s", "annotations": annotations},
		"spec": map[string]any{"ports": []map[string]any{
			{"name": "h-abc", "protocol": "TCP", "port": 80, "targetPort": 8787},
		}},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/namespaces/jupyter-pods/services/h-abc-s" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(svc)
	}))
	t.Cleanup(srv.Close)

	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &Client{http: srv.Client(), tokenPath: token, apiBase: srv.URL, namespace: "jupyter-pods"}
}

// TestGetWorkspaceServiceReadsPathRewrite verifies the rewrite prefix survives
// the whole round trip: Kubernetes Service JSON -> K8sService.
//
// Why: the unit test above covers the parser; this covers that the annotation
// is actually decoded from the API response, next to the port workspace-proxy
// already took from the same object.
func TestGetWorkspaceServiceReadsPathRewrite(t *testing.T) {
	tests := []struct {
		name        string
		annotations map[string]string
		want        K8sService
	}{
		{
			name:        "JupyterLab",
			annotations: map[string]string{ambassadorConfigAnnotation: hatcheryMapping("/lw-workspace/proxy/")},
			want:        K8sService{Name: "h-abc-s", Port: 80, Namespace: "jupyter-pods", PathRewrite: "/lw-workspace/proxy", HasPathRewrite: true},
		},
		{
			name:        "RStudio",
			annotations: map[string]string{ambassadorConfigAnnotation: hatcheryMapping("/")},
			want:        K8sService{Name: "h-abc-s", Port: 80, Namespace: "jupyter-pods", PathRewrite: "", HasPathRewrite: true},
		},
		{
			name:        "no annotations",
			annotations: nil,
			want:        K8sService{Name: "h-abc-s", Port: 80, Namespace: "jupyter-pods"},
		},
		{
			name:        "unrelated annotations only",
			annotations: map[string]string{"example.com/other": "rewrite: /"},
			want:        K8sService{Name: "h-abc-s", Port: 80, Namespace: "jupyter-pods"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := fakeAPI(t, tt.annotations).GetWorkspaceService(context.Background(), "h-abc-s")
			if err != nil {
				t.Fatalf("GetWorkspaceService: %v", err)
			}
			if got != tt.want {
				t.Errorf("GetWorkspaceService() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
