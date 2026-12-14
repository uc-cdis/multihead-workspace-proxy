package kubernetes

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/uc-cdis/workspace-proxy/internal/validation"
)

// ---- Kubernetes service discovery ----
//
// workspace-proxy queries the K8s API at request time (with per-user caching) to
// resolve each user's Hatchery workspace Service, and routes to that Service's
// cluster-local DNS name and first port.
//
// Note: Hatchery also writes a routing target into the getambassador.io/config
// annotation (e.g. {nodeIP}:{nodePort} for external/GPU nodes, an ALB for
// ECS). That target is not used; such workspaces only work if the Service's
// cluster DNS name and first port also reach them. Only the annotation's
// "rewrite:" value is read, as the workspace's path prefix (see
// K8sService.PathRewrite).

const (
	tokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	caPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	apiBase   = "https://kubernetes.default.svc"
)

// Client wraps in-cluster credentials for Kubernetes API calls.
// TokenPath is stored rather than the token itself so that Bound Service Account
// Token rotation (EKS/GKE default — tokens expire every 1h) is picked up on every
// API call without requiring a pod restart.
type Client struct {
	http      *http.Client
	tokenPath string // re-read on every request — never cached in memory
	apiBase   string
	namespace string
}

type K8sService struct {
	Name      string
	Port      int32
	Namespace string

	// PathRewrite is the path prefix the workspace container expects on every
	// request, taken from the "rewrite:" line of the Ambassador mapping Hatchery
	// writes on the Service (Hatchery's per-container "path-rewrite" setting).
	// It has no trailing slash, so "" means the container serves at the root
	// (RStudio, "path-rewrite": "/"), while JupyterLab, which runs with
	// base_url=/lw-workspace/proxy/, gives "/lw-workspace/proxy".
	// HasPathRewrite is false when the annotation or its rewrite line is
	// missing or unusable; callers then keep their default.
	PathRewrite    string
	HasPathRewrite bool
}

type k8sServiceItem struct {
	Metadata struct {
		Name        string            `json:"name"`
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`

	Spec struct {
		Ports []struct {
			Port int32 `json:"port"`
		} `json:"ports"`
	} `json:"spec"`
}

func serviceFromK8sItem(item k8sServiceItem, namespace string) K8sService {
	var port int32
	if len(item.Spec.Ports) > 0 {
		port = item.Spec.Ports[0].Port
	}

	rewrite, hasRewrite := pathRewriteFromAmbassadorConfig(item.Metadata.Annotations[ambassadorConfigAnnotation])

	return K8sService{
		Name:           item.Metadata.Name,
		Port:           port,
		Namespace:      namespace,
		PathRewrite:    rewrite,
		HasPathRewrite: hasRewrite,
	}
}

// ambassadorConfigAnnotation is where Hatchery records how a workspace is
// routed. Ambassador itself is gone, but the annotation is still written and
// its "rewrite:" value is the one per-workspace statement of which path prefix
// the container serves under.
const ambassadorConfigAnnotation = "getambassador.io/config"

var rewriteLineRE = regexp.MustCompile(`(?m)^rewrite:[ \t]*(\S*)[ \t]*$`)

// pathRewriteFromAmbassadorConfig extracts and normalizes the "rewrite:" value
// from the Ambassador mapping text Hatchery writes. The result has no trailing
// slash ("/" becomes ""). ok is false, and the caller must use its default,
// when the line is absent or the value is not a plain absolute path: the value
// ends up in the upstream request path, so anything with a scheme, query,
// fragment or dot segments is refused rather than cleaned up.
func pathRewriteFromAmbassadorConfig(config string) (rewrite string, ok bool) {
	m := rewriteLineRE.FindStringSubmatch(config)
	if m == nil {
		return "", false
	}
	value := strings.Trim(m[1], `"'`)
	if !strings.HasPrefix(value, "/") {
		return "", false
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '/', r == '-', r == '_', r == '.', r == '~':
		default:
			return "", false
		}
	}
	trimmed := strings.TrimRight(value, "/")
	for _, segment := range strings.Split(trimmed, "/")[1:] {
		if segment == "" || segment == "." || segment == ".." {
			return "", false
		}
	}
	return trimmed, true
}

type apiStatusError struct {
	statusCode int
	status     string
	body       string
}

func (e *apiStatusError) Error() string {
	if e.body == "" {
		return fmt.Sprintf("Kubernetes API returned %s", e.status)
	}
	return fmt.Sprintf("Kubernetes API returned %s: %s", e.status, e.body)
}

func (k8s *Client) getJSON(ctx context.Context, apiURL string, out any) error {
	token, err := k8s.bearerToken()
	if err != nil {
		return fmt.Errorf("service account token unavailable: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, http.NoBody)
	if err != nil {
		return fmt.Errorf("create Kubernetes request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	resp, err := k8s.http.Do(req)
	if err != nil {
		return fmt.Errorf("call Kubernetes API: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			log.Printf("failed to close response body: %v", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		return newAPIStatusError(resp)
	}

	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode Kubernetes response: %w", err)
	}

	return nil
}

func newAPIStatusError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return &apiStatusError{
		statusCode: resp.StatusCode,
		status:     resp.Status,
		body:       strings.TrimSpace(string(body)),
	}
}

func (k8s *Client) GetWorkspaceService(ctx context.Context, name string) (K8sService, error) {
	if err := requireDNS1123Label("namespace", k8s.namespace); err != nil {
		return K8sService{}, err
	}
	if err := requireDNS1123Label("workspace service name", name); err != nil {
		return K8sService{}, err
	}

	apiURL, err := url.JoinPath(k8s.apiBase, "api", "v1", "namespaces", k8s.namespace, "services", name)
	if err != nil {
		return K8sService{}, fmt.Errorf("build Kubernetes service URL: %w", err)
	}

	var raw k8sServiceItem
	err = k8s.getJSON(ctx, apiURL, &raw)
	if err != nil {
		var statusErr *apiStatusError
		if errors.As(err, &statusErr) && statusErr.statusCode == http.StatusNotFound {
			return K8sService{}, fmt.Errorf("workspace service %q not found", name)
		}

		return K8sService{}, fmt.Errorf("get Kubernetes service %q: %w", name, err)
	}

	return serviceFromK8sItem(raw, k8s.namespace), nil
}

// BearerToken reads the current service account token from disk.
// Returns an error if the token cannot be read so callers can return 502 rather
// than silently forwarding an expired credential.
func (c *Client) bearerToken() (string, error) {
	b, err := os.ReadFile(c.tokenPath)
	if err != nil {
		return "", fmt.Errorf("read service account token from %q: %w", c.tokenPath, err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return "", fmt.Errorf("service account token file %q is empty", c.tokenPath)
	}
	return token, nil
}

var ErrNotInCluster = errors.New("not running in-cluster")

func New(namespace string) (*Client, error) {
	if err := requireDNS1123Label("namespace", namespace); err != nil {
		return nil, err
	}

	// Check presence only; bearerToken reads the file later so rotated tokens are picked up.
	if _, err := os.Stat(tokenPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotInCluster
		}
		return nil, fmt.Errorf("checking service account token at %q: %w", tokenPath, err)
	}

	var tlsCfg *tls.Config

	caBytes, err := os.ReadFile(caPath)
	if err == nil {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caBytes) {
			return nil, fmt.Errorf("parsing Kubernetes CA cert at %q: no PEM certificates found", caPath)
		}

		tlsCfg = &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("reading Kubernetes CA cert at %q: %w", caPath, err)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsCfg

	return &Client{
		http: &http.Client{
			Transport: transport,
			Timeout:   5 * time.Second,
		},
		tokenPath: tokenPath,
		apiBase:   apiBase,
		namespace: namespace,
	}, nil
}

func requireDNS1123Label(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required", field)
	}
	if !validation.IsDNS1123Label(value) {
		return fmt.Errorf("%s %q must be a valid DNS-1123 label", field, value)
	}
	return nil
}
