package config

import (
	"os"
	"strconv"
	"strings"

	"github.com/uc-cdis/workspace-proxy/internal/validation"
)

func validPort(s string) bool {
	n, err := strconv.Atoi(s)
	if err != nil {
		return false
	}

	return n >= 0 && n <= 65535
}

type Config struct {
	ListenAddr         string
	WorkspaceNamespace string
	JEG                JEGConfig
	Authz              AuthzConfig
	// DisabledExtensions are JupyterLab plugin ids injected into the page config
	// served to browsers. Empty (the default) leaves JupyterLab untouched.
	DisabledExtensions []string
	// BlockedPathPrefixes are request path prefixes (e.g. "/nbconvert") the
	// proxy answers with 403 instead of forwarding to the workspace. Empty (the
	// default) blocks nothing.
	BlockedPathPrefixes []string
}

// AuthzConfig configures the arborist authentication/authorization check
// applied to every workspace request.
type AuthzConfig struct {
	// ArboristURL is the base URL of the arborist service (e.g.
	// http://arborist-service).
	ArboristURL string
	// Resource, Method and Service are the arborist authz check applied to
	// every workspace request.
	Resource string
	Method   string
	Service  string
}

type JEGConfig struct {
	GatewayURL       string
	KernelSpecPolicy string
}

func Load() Config {
	return Config{
		ListenAddr:         ":" + envOrDefaultWithValidation("LISTEN_ADDR", "8080", validPort),
		WorkspaceNamespace: envOrDefaultWithValidation("WORKSPACE_NAMESPACE", "jupyter-pods", validation.IsDNS1123Label),
		Authz: AuthzConfig{
			ArboristURL: envOrDefault("ARBORIST_URL", "http://arborist-service"),
			Resource:    envOrDefault("AUTHZ_RESOURCE", "/workspace"),
			Method:      envOrDefault("AUTHZ_METHOD", "access"),
			Service:     envOrDefault("AUTHZ_SERVICE", "jupyterhub"),
		},
		JEG: JEGConfig{
			GatewayURL:       envOrDefault("JEG_GATEWAY_URL", ""),
			KernelSpecPolicy: envOrDefault("JEG_KERNEL_SPEC_POLICY", ""),
		},
		DisabledExtensions:  splitList(os.Getenv("DISABLED_EXTENSIONS")),
		BlockedPathPrefixes: splitList(os.Getenv("BLOCKED_PATH_PREFIXES")),
	}
}

// splitList splits a comma-separated list, trimming spaces and dropping blanks.
func splitList(s string) []string {
	var out []string
	for _, item := range strings.Split(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envOrDefaultWithValidation(key, fallback string, valid func(string) bool) string {
	v := os.Getenv(key)
	if v == "" || !valid(v) {
		return fallback
	}
	return v
}
