package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"regexp"
	"strconv"
)

// maxRewriteBodyBytes is the largest HTML body the hook will buffer and rewrite.
// JupyterLab's index page is a few KiB; anything bigger is not that page.
const maxRewriteBodyBytes = 4 << 20

// configTagRE matches the <script> element JupyterLab uses to hand its page
// config to the browser. Group 2 is the JSON document.
var configTagRE = regexp.MustCompile(`(?s)(<script\b[^>]*\bid="jupyter-config-data"[^>]*>)(.*?)(</script>)`)

// DisableExtensions returns a response hook that adds the given JupyterLab
// plugin ids to the disabledExtensions list of the page config embedded in the
// JupyterLab index HTML, so the browser does not load those plugins (for
// example the Download actions).
//
// The hook is best-effort. Anything other than a plain, successful, reasonably
// sized HTML page with a parseable page config is passed through unchanged and
// without an error, because an error would be answered with a 502 and break
// the workspace instead of just skipping the policy. The one exception is a
// failure to read the upstream body, which cannot be served intact.
//
// The response body must not be content-encoded. Callers should arrange this
// for the requests they apply the hook to, by not forwarding the browser's
// Accept-Encoding (Go's transport then negotiates and decodes gzip itself).
func DisableExtensions(ids []string) func(*http.Response) error {
	return func(resp *http.Response) error {
		if len(ids) == 0 || !rewritable(resp) {
			return nil
		}

		body, err := io.ReadAll(io.LimitReader(resp.Body, maxRewriteBodyBytes+1))
		if err != nil {
			return fmt.Errorf("reading page to disable extensions: %w", err)
		}
		if len(body) > maxRewriteBodyBytes {
			// Too big to be the JupyterLab page. Put back what was read and
			// stream the rest untouched.
			resp.Body = &joinedBody{Reader: io.MultiReader(bytes.NewReader(body), resp.Body), Closer: resp.Body}
			return nil
		}
		_ = resp.Body.Close()

		rewritten, ok := rewritePage(body, ids)
		if !ok {
			resp.Body = io.NopCloser(bytes.NewReader(body))
			return nil
		}

		resp.Body = io.NopCloser(bytes.NewReader(rewritten))
		resp.ContentLength = int64(len(rewritten))
		resp.Header.Set("Content-Length", strconv.Itoa(len(rewritten)))
		// The validators describe the upstream's bytes, not ours.
		resp.Header.Del("Etag")
		resp.Header.Del("Last-Modified")
		return nil
	}
}

// joinedBody reads from Reader and closes Closer.
type joinedBody struct {
	io.Reader
	io.Closer
}

// rewritable reports whether resp is a response the hook may rewrite.
func rewritable(resp *http.Response) bool {
	if resp.StatusCode != http.StatusOK || resp.Body == nil || resp.Body == http.NoBody {
		return false
	}
	if resp.Header.Get("Content-Encoding") != "" || resp.ContentLength > maxRewriteBodyBytes {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return err == nil && mediaType == "text/html"
}

// rewritePage returns html with ids merged into the page config. ok is false
// (and the problem logged) when the page has no usable config.
func rewritePage(html []byte, ids []string) (out []byte, ok bool) {
	loc := configTagRE.FindSubmatchIndex(html)
	if loc == nil {
		return nil, false
	}
	start, end := loc[4], loc[5]

	merged, err := mergeDisabledExtensions(html[start:end], ids)
	if err != nil {
		slog.Warn("not disabling JupyterLab extensions: unusable page config", slog.String("error", err.Error()))
		return nil, false
	}

	out = make([]byte, 0, len(html)+len(merged)-(end-start))
	out = append(out, html[:start]...)
	out = append(out, merged...)
	out = append(out, html[end:]...)
	return out, true
}

// mergeDisabledExtensions adds ids to the disabledExtensions entry of the
// jupyter-config-data JSON document and returns the new document.
//
// JupyterLab serves disabledExtensions as an array of plugin ids; the object
// form ({"id": true}) used in labconfig/page_config.json is accepted too and
// kept as an object. The result is compact JSON with <, > and & escaped, so
// it is safe inside a <script> element. Values of all other keys are copied
// verbatim.
func mergeDisabledExtensions(configJSON []byte, ids []string) ([]byte, error) {
	if len(ids) == 0 {
		return configJSON, nil
	}

	var cfg map[string]json.RawMessage
	if err := json.Unmarshal(configJSON, &cfg); err != nil {
		return nil, fmt.Errorf("page config is not valid JSON: %w", err)
	}
	if cfg == nil {
		return nil, fmt.Errorf("page config is not a JSON object")
	}

	var merged json.RawMessage
	var err error
	existing := bytes.TrimSpace(cfg["disabledExtensions"])
	switch {
	case len(existing) == 0 || bytes.Equal(existing, []byte("null")):
		merged, err = json.Marshal(appendUnique(nil, ids))
	case existing[0] == '[':
		var list []string
		if err = json.Unmarshal(existing, &list); err != nil {
			return nil, fmt.Errorf("disabledExtensions is not a list of strings: %w", err)
		}
		merged, err = json.Marshal(appendUnique(list, ids))
	case existing[0] == '{':
		var obj map[string]json.RawMessage
		if err = json.Unmarshal(existing, &obj); err != nil {
			return nil, fmt.Errorf("disabledExtensions is not an object: %w", err)
		}
		for _, id := range ids {
			obj[id] = json.RawMessage("true")
		}
		merged, err = json.Marshal(obj)
	default:
		return nil, fmt.Errorf("disabledExtensions has an unsupported type")
	}
	if err != nil {
		return nil, err
	}
	cfg["disabledExtensions"] = merged

	return json.Marshal(cfg)
}

// appendUnique appends the items of add that are not already in list.
func appendUnique(list, add []string) []string {
	seen := make(map[string]bool, len(list)+len(add))
	for _, s := range list {
		seen[s] = true
	}
	for _, s := range add {
		if !seen[s] {
			seen[s] = true
			list = append(list, s)
		}
	}
	return list
}
