package workspace

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/uc-cdis/workspace-proxy/internal/identity"
	"github.com/uc-cdis/workspace-proxy/kubernetes"
	"github.com/uc-cdis/workspace-proxy/proxy"
)

const upstreamCacheTTL = 30 * time.Second

func escapism(input string) string {
	const safe = "abcdefghijklmnopqrstuvwxyz0123456789"
	var sb strings.Builder
	for _, ch := range input {
		if strings.ContainsRune(safe, ch) {
			sb.WriteRune(ch)
		} else {
			fmt.Fprintf(&sb, "-%2x", ch)
		}
	}
	return sb.String()
}

// userToServiceName derives the Hatchery per-user ClusterIP service name.
// Matches pods.go: fmt.Sprintf("h-%s-s", escapism(userName))
func userToServiceName(username string) string {
	return fmt.Sprintf("h-%s-s", escapism(username))
}

// upstreamEntry is a cached workspace upstream with an expiry time. prefix is
// the path prefix the workspace container serves under: "" for a container that
// serves at the root, otherwise an absolute path without a trailing slash.
type upstreamEntry struct {
	upstream string
	prefix   string
	expires  time.Time
}

// upstreamCache caches the resolved upstream per username.
// TTL is 30s — short enough to pick up pod-restart port changes, long enough
// to avoid K8s API calls on every WebSocket frame heartbeat.
var upstreamCache sync.Map // map[string]*upstreamEntry

// LookupUpstream returns the HTTP upstream base URL of the given user's
// workspace, using the cache when valid and querying K8s when not. It returns
// an error (and caches nothing) when the user's workspace service is not found.
func LookupUpstream(ctx context.Context, k8s *kubernetes.Client, namespace, username string) (string, error) {
	upstream, _, err := lookupWorkspace(ctx, k8s, namespace, username)
	return upstream, err
}

// lookupWorkspace is LookupUpstream that also returns the path prefix the
// workspace container serves under.
func lookupWorkspace(ctx context.Context, k8s *kubernetes.Client, namespace, username string) (upstream, prefix string, err error) {
	if v, ok := upstreamCache.Load(username); ok {
		entry := v.(*upstreamEntry)
		if time.Now().Before(entry.expires) {
			return entry.upstream, entry.prefix, nil
		}
		upstreamCache.Delete(username)
	}

	svcName := userToServiceName(username)

	upstream, prefix, err = resolveUpstream(ctx, k8s, namespace, svcName)
	if err != nil {
		return "", "", err
	}

	upstreamCache.Store(username, &upstreamEntry{
		upstream: upstream,
		prefix:   prefix,
		expires:  time.Now().Add(upstreamCacheTTL),
	})
	return upstream, prefix, nil
}

// resolveUpstream fetches the user's K8s Service object and returns its
// cluster-local upstream URL and the path prefix its container serves under.
func resolveUpstream(ctx context.Context, k8s *kubernetes.Client, namespace, serviceName string) (upstream, prefix string, err error) {
	if k8s == nil {
		// Not in-cluster (local dev without service account) — plain DNS + port 80.
		return fmt.Sprintf("http://%s.%s.svc.cluster.local:80", serviceName, namespace), upstreamPrefix, nil
	}

	service, err := k8s.GetWorkspaceService(ctx, serviceName)
	if err != nil {
		return "", "", err
	}

	// Hatchery's "path-rewrite" for the workspace container wins when present
	// (JupyterLab: /lw-workspace/proxy/, RStudio: /). Without it, assume
	// JupyterLab, which is what every workspace was before this was read.
	prefix = upstreamPrefix
	if service.HasPathRewrite {
		prefix = service.PathRewrite
	}

	return fmt.Sprintf("http://%s.%s.svc.cluster.local:%d", service.Name, service.Namespace, service.Port), prefix, nil
}

const upstreamPrefix = proxy.UpstreamPrefix

// ensureUpstreamPrefix returns path as the workspace container expects it:
// under prefix, added when missing. An empty prefix is a container that serves
// at the root, so path goes through unchanged.
func ensureUpstreamPrefix(path, prefix string) string {
	if prefix == "" {
		if path == "" {
			return "/"
		}
		return path
	}
	if path == "" {
		return prefix
	}
	if strings.HasPrefix(path, prefix+"/") || path == prefix {
		return path
	}
	return prefix + path
}

type HTTPServer struct {
	logger    *slog.Logger
	K8s       *kubernetes.Client
	namespace string
	// disableExtensions rewrites JupyterLab page loads so the configured
	// plugins are disabled. It is nil when no extensions are configured.
	disableExtensions func(*http.Response) error
	// blockedPaths are cleaned absolute path prefixes answered with 403.
	blockedPaths []string
}

// NewHTTPClientProxy returns the handler that proxies workspace traffic.
// disabledExtensions lists JupyterLab plugin ids (for example
// "@jupyterlab/docmanager-extension:download") to disable in every JupyterLab
// page served to a browser; empty leaves JupyterLab untouched.
// blockedPathPrefixes lists path prefixes (for example "/nbconvert") that are
// answered with 403 instead of being forwarded; empty blocks nothing.
func NewHTTPClientProxy(logger *slog.Logger, k8s *kubernetes.Client, namespace string, disabledExtensions, blockedPathPrefixes []string) *HTTPServer {
	server := &HTTPServer{
		logger:    logger,
		K8s:       k8s,
		namespace: namespace,
	}
	server.blockedPaths = cleanPrefixes(blockedPathPrefixes)
	if len(disabledExtensions) > 0 {
		server.disableExtensions = proxy.DisableExtensions(disabledExtensions)
	}
	return server
}

// cleanPrefixes normalizes configured path prefixes to cleaned absolute paths
// ("nbconvert/" becomes "/nbconvert"). An entry that would match every request
// ("", "/") is dropped rather than blocking the whole workspace.
func cleanPrefixes(prefixes []string) []string {
	var out []string
	for _, p := range prefixes {
		if p = path.Clean("/" + strings.TrimSpace(p)); p != "/" {
			out = append(out, p)
		}
	}
	return out
}

// isBlocked reports whether the request path falls under a blocked prefix.
//
// The path is matched after resolving dot segments and doubled slashes, with
// and without the nginx prefix (/lw-workspace/proxy) in front, so re-spelling a
// path cannot slip past the check. Over-blocking an odd spelling is acceptable;
// under-blocking is not. Matching is by whole path segment: "/nbconvert" covers
// "/nbconvert/html/x" but not "/nbconvertish".
func (server *HTTPServer) isBlocked(r *http.Request) bool {
	if len(server.blockedPaths) == 0 {
		return false
	}
	raw := r.URL.Path
	candidates := []string{path.Clean("/" + raw)}
	if rest, ok := strings.CutPrefix(raw, upstreamPrefix+"/"); ok {
		candidates = append(candidates, path.Clean("/"+rest))
	}
	if rest, ok := strings.CutPrefix(candidates[0], upstreamPrefix+"/"); ok {
		candidates = append(candidates, "/"+rest)
	}
	for _, candidate := range candidates {
		for _, prefix := range server.blockedPaths {
			if candidate == prefix || strings.HasPrefix(candidate, prefix+"/") {
				return true
			}
		}
	}
	return false
}

// isPageLoad reports whether r is a browser loading a JupyterLab page: a GET
// for /lab or /doc (or below) that accepts HTML. API calls, scripts and user
// files under other paths never match, so they are never buffered or rewritten.
func isPageLoad(r *http.Request) bool {
	if r.Method != http.MethodGet || !strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") {
		return false
	}
	path := r.URL.Path
	if strings.HasPrefix(path, upstreamPrefix+"/") {
		path = strings.TrimPrefix(path, upstreamPrefix)
	}
	for _, app := range []string{"/lab", "/doc"} {
		if path == app || strings.HasPrefix(path, app+"/") {
			return true
		}
	}
	return false
}

func (server *HTTPServer) ProxyHandler(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, ok := identity.FromContext(ctx)
	if !ok {
		http.Error(w, "Forbidden", http.StatusForbidden)
		server.logger.WarnContext(r.Context(), "access27",
			slog.String("user_hash", ""),
			slog.String("upstream", ""),
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.Int("status", http.StatusForbidden),
		)
		return
	}
	remoteUser := id.Username
	userHash := identity.Hash(id)

	// Refuse blocked paths before touching the workspace: the decision does not
	// depend on whether it is running, and needs no Kubernetes lookup.
	if server.isBlocked(r) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		server.logger.WarnContext(r.Context(), "access32",
			slog.String("user_hash", userHash),
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.Int("status", http.StatusForbidden),
			slog.String("reason", "blocked path prefix"),
		)
		return
	}

	// Resolve the upstream by querying the user's K8s Service object (cached 30s).
	upstreamStr, prefix, err := lookupWorkspace(ctx, server.K8s, server.namespace, remoteUser)
	if err != nil {
		http.Error(w, "Bad Gateway: workspace not running", http.StatusBadGateway)

		server.logger.ErrorContext(r.Context(), "access28",
			slog.String("user_hash", userHash),
			slog.String("upstream", ""),
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.Int("status", http.StatusBadGateway),
			slog.String("error", err.Error()),
		)
		return
	}

	target, err := url.Parse(upstreamStr)
	if err != nil || target.Scheme == "" || target.Host == "" {
		http.Error(w, "Bad Gateway: invalid workspace upstream", http.StatusBadGateway)
		server.logger.ErrorContext(r.Context(), "access30",
			slog.String("user_hash", userHash),
			slog.String("upstream", upstreamStr),
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.Int("status", http.StatusBadGateway),
			slog.Any("error", err),
		)
		return
	}

	// With remoteKernelsBaseUrl active, all kernel/session API requests from the
	// browser go through the routes mounted at /jeg-proxy. This handler only proxies
	// container-local traffic: files, terminals, static assets, etc.

	requestTarget := *target
	requestTarget.Path = ensureUpstreamPrefix(r.URL.Path, prefix)
	if r.URL.RawPath != "" {
		requestTarget.RawPath = ensureUpstreamPrefix(r.URL.RawPath, prefix)
	}
	requestTarget.RawQuery = r.URL.RawQuery

	var hook func(*http.Response) error
	if server.disableExtensions != nil && isPageLoad(r) {
		hook = server.disableExtensions
		// The rewrite needs a plain body. Without an explicit Accept-Encoding
		// Go's transport asks for gzip itself and decodes the response, so the
		// hook never sees brotli or another encoding it cannot read. Only page
		// loads pay for this; scripts and API calls keep their compression.
		r.Header.Del("Accept-Encoding")
	}
	status := proxy.ProxyWithResponseHook(w, r, &requestTarget, hook)
	if status == http.StatusBadGateway {
		// The workspace may have restarted or moved since it was discovered.
		upstreamCache.Delete(remoteUser)
	}
	server.logger.InfoContext(r.Context(), "access31",
		slog.String("user_hash", userHash),
		slog.String("upstream", upstreamStr),
		slog.String("method", r.Method),
		slog.String("path", r.URL.Path),
		slog.Int("status", status),
	)
}
