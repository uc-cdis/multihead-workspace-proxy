package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

const (
	docManagerDownload  = "@jupyterlab/docmanager-extension:download"
	fileBrowserDownload = "@jupyterlab/filebrowser-extension:download"
)

var downloadIDs = []string{docManagerDownload, fileBrowserDownload}

var testConfigTagRE = regexp.MustCompile(`(?s)<script id="jupyter-config-data"[^>]*>(.*?)</script>`)

// labFixture returns the index page served by a stock JupyterLab 4 server
// (testdata/lab_index.html, captured from `jupyter lab` with its filesystem
// paths replaced by placeholders).
func labFixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/lab_index.html")
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	return b
}

// pageConfigOf decodes the JSON inside the jupyter-config-data script tag.
func pageConfigOf(t *testing.T, html []byte) map[string]any {
	t.Helper()
	m := testConfigTagRE.FindSubmatch(html)
	if m == nil {
		t.Fatalf("no jupyter-config-data tag in:\n%s", html)
	}
	dec := json.NewDecoder(bytes.NewReader(m[1]))
	dec.UseNumber()
	var cfg map[string]any
	if err := dec.Decode(&cfg); err != nil {
		t.Fatalf("decoding page config: %v", err)
	}
	return cfg
}

func htmlWithConfig(configJSON string) []byte {
	return []byte(`<!doctype html><html><head><script id="jupyter-config-data" type="application/json">` +
		configJSON + `</script></head><body></body></html>`)
}

func htmlResponse(body []byte) *http.Response {
	h := http.Header{}
	h.Set("Content-Type", "text/html; charset=UTF-8")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("Etag", `"upstream-etag"`)
	h.Set("Last-Modified", "Tue, 08 Dec 2026 16:56:31 GMT")
	return &http.Response{
		StatusCode:    http.StatusOK,
		Header:        h,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}

func bodyOf(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading response body: %v", err)
	}
	return b
}

// disabledOf returns the disabledExtensions array from a decoded page config.
func disabledOf(t *testing.T, cfg map[string]any) []string {
	t.Helper()
	list, ok := cfg["disabledExtensions"].([]any)
	if !ok {
		t.Fatalf("disabledExtensions = %#v, want an array", cfg["disabledExtensions"])
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		s, ok := v.(string)
		if !ok {
			t.Fatalf("disabledExtensions entry %#v is not a string", v)
		}
		out = append(out, s)
	}
	return out
}

func decodeObject(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("decoding %s: %v", raw, err)
	}
	return m
}

// TestMergeDisabledExtensionsArray verifies the common case: the page config
// already carries disabledExtensions as an array, and the new ids are appended
// after the existing ones without duplicates.
//
// Why: a stock JupyterLab server emits disabledExtensions as an array of plugin
// ids (an empty one by default, and it flattens a labconfig object into an
// array). Dropping an id that the operator or an image already disabled, or
// listing one twice, would change what the user sees beyond the intended policy.
func TestMergeDisabledExtensionsArray(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{"empty array (stock server)", `{"disabledExtensions":[]}`, downloadIDs},
		{"existing entries kept first", `{"disabledExtensions":["a:b"]}`, []string{"a:b", docManagerDownload, fileBrowserDownload}},
		{"already present once", `{"disabledExtensions":["a:b","` + docManagerDownload + `"]}`, []string{"a:b", docManagerDownload, fileBrowserDownload}},
		{"all already present", `{"disabledExtensions":["` + fileBrowserDownload + `","` + docManagerDownload + `"]}`, []string{fileBrowserDownload, docManagerDownload}},
		{"key absent", `{"baseUrl":"/x/"}`, downloadIDs},
		{"key null", `{"disabledExtensions":null}`, downloadIDs},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, err := mergeDisabledExtensions([]byte(tc.in), downloadIDs)
			if err != nil {
				t.Fatalf("mergeDisabledExtensions: %v", err)
			}
			got := disabledOf(t, decodeObject(t, out))
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("disabledExtensions = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestMergeDisabledExtensionsObject verifies the object form
// ({"plugin:id": true}) used by labconfig/page_config.json is also merged.
//
// Why: the browser accepts either shape, and an image or proxy in front of
// JupyterLab could hand us the object form. Treating it as an error would
// silently skip the policy, and an id mapped to false must end up disabled
// because the proxy's policy wins.
func TestMergeDisabledExtensionsObject(t *testing.T) {
	in := `{"disabledExtensions":{"a:b":true,"` + docManagerDownload + `":false}}`
	out, err := mergeDisabledExtensions([]byte(in), downloadIDs)
	if err != nil {
		t.Fatalf("mergeDisabledExtensions: %v", err)
	}
	got, ok := decodeObject(t, out)["disabledExtensions"].(map[string]any)
	if !ok {
		t.Fatalf("disabledExtensions in %s is not an object", out)
	}
	want := map[string]any{"a:b": true, docManagerDownload: true, fileBrowserDownload: true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("disabledExtensions = %v, want %v", got, want)
	}
}

// TestMergeDisabledExtensionsRejectsBadShapes verifies input that is not a
// page config, or whose disabledExtensions has an unusable type, returns an
// error rather than a guess.
//
// Why: the caller turns an error into "serve the original page", which is the
// only safe reaction to a document we do not understand. Silently coercing a
// string or a number into a list could corrupt the page config.
func TestMergeDisabledExtensionsRejectsBadShapes(t *testing.T) {
	for name, in := range map[string]string{
		"not json":         `{nope`,
		"top level array":  `[]`,
		"string value":     `{"disabledExtensions":"a:b"}`,
		"number value":     `{"disabledExtensions":42}`,
		"non-string entry": `{"disabledExtensions":[1]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if out, err := mergeDisabledExtensions([]byte(in), downloadIDs); err == nil {
				t.Errorf("expected an error, got output %s", out)
			}
		})
	}
}

// TestMergeDisabledExtensionsPreservesOtherKeys verifies keys other than
// disabledExtensions pass through with identical values, including integers
// too large for a float64.
//
// Why: the page config carries URLs, paths and flags that JupyterLab depends
// on. Round-tripping through generic Go types (float64, reordered nested
// values) could change them in ways that only show up as a broken workspace.
func TestMergeDisabledExtensionsPreservesOtherKeys(t *testing.T) {
	in := `{"big":12345678901234567890,"nested":{"a":[1,2,{"b":null}],"s":"x"},"flag":false,"disabledExtensions":[]}`
	out, err := mergeDisabledExtensions([]byte(in), downloadIDs)
	if err != nil {
		t.Fatalf("mergeDisabledExtensions: %v", err)
	}
	for _, want := range []string{
		`"big":12345678901234567890`,
		`"nested":{"a":[1,2,{"b":null}],"s":"x"}`,
		`"flag":false`,
	} {
		if !bytes.Contains(out, []byte(want)) {
			t.Errorf("output %s lost %s", out, want)
		}
	}
}

// TestMergeDisabledExtensionsIsScriptSafe verifies the output cannot close the
// surrounding <script> element, even when existing values or the configured
// ids contain markup characters.
//
// Why: the JSON is written back inside <script type="application/json">. A
// value containing "</script>" would end the element early and let the rest be
// parsed as HTML, which is script injection into the workspace origin.
func TestMergeDisabledExtensionsIsScriptSafe(t *testing.T) {
	in := `{"note":"</script><img src=x onerror=alert(1)>","disabledExtensions":[]}`
	ids := []string{"x<y&z"}
	out, err := mergeDisabledExtensions([]byte(in), ids)
	if err != nil {
		t.Fatalf("mergeDisabledExtensions: %v", err)
	}
	if bytes.ContainsAny(out, "<>&") {
		t.Errorf("output contains unescaped markup characters: %s", out)
	}
	got := decodeObject(t, out)
	if got["note"] != "</script><img src=x onerror=alert(1)>" {
		t.Errorf("note changed: %v", got["note"])
	}
	if list := disabledOf(t, got); !reflect.DeepEqual(list, ids) {
		t.Errorf("disabledExtensions = %v, want %v", list, ids)
	}
}

// TestMergeDisabledExtensionsNoIDsIsNoop verifies that with nothing to add the
// input is returned byte for byte.
//
// Why: the feature is off by default. An empty configuration must not
// re-serialize (and so subtly alter) every page.
func TestMergeDisabledExtensionsNoIDsIsNoop(t *testing.T) {
	in := []byte(`{ "disabledExtensions" : [ ] , "a" : 1 }`)
	out, err := mergeDisabledExtensions(in, nil)
	if err != nil {
		t.Fatalf("mergeDisabledExtensions: %v", err)
	}
	if !bytes.Equal(out, in) {
		t.Errorf("output = %s, want input unchanged", out)
	}
}

// TestDisableExtensionsRewritesStockLabIndex runs the hook over the index page
// of a real JupyterLab server.
//
// Why: this is the end-state the change exists for: the HTML that reaches the
// browser lists the download plugins as disabled, and nothing else about the
// page changes, so JupyterLab keeps working apart from the missing Download
// actions.
func TestDisableExtensionsRewritesStockLabIndex(t *testing.T) {
	fixture := labFixture(t)
	if before := disabledOf(t, pageConfigOf(t, fixture)); len(before) != 0 {
		t.Fatalf("fixture should start with no disabled extensions, got %v", before)
	}

	resp := htmlResponse(fixture)
	if err := DisableExtensions(downloadIDs)(resp); err != nil {
		t.Fatalf("hook returned error: %v", err)
	}
	got := bodyOf(t, resp)

	if list := disabledOf(t, pageConfigOf(t, got)); !reflect.DeepEqual(list, downloadIDs) {
		t.Errorf("disabledExtensions = %v, want %v", list, downloadIDs)
	}

	// Everything except disabledExtensions is unchanged.
	want, have := pageConfigOf(t, fixture), pageConfigOf(t, got)
	delete(want, "disabledExtensions")
	delete(have, "disabledExtensions")
	if !reflect.DeepEqual(want, have) {
		t.Errorf("page config changed beyond disabledExtensions")
	}
	// The HTML around the config tag is untouched.
	if !bytes.Equal(testConfigTagRE.ReplaceAll(fixture, nil), testConfigTagRE.ReplaceAll(got, nil)) {
		t.Errorf("HTML outside the config tag changed")
	}
}

// TestDisableExtensionsFixesResponseHeaders verifies the response headers match
// the rewritten body.
//
// Why: a stale Content-Length truncates or hangs the page in the browser, and a
// kept ETag/Last-Modified lets a browser or cache revalidate against the
// upstream's validator and keep serving an old rewrite after the policy changes.
func TestDisableExtensionsFixesResponseHeaders(t *testing.T) {
	resp := htmlResponse(labFixture(t))
	if err := DisableExtensions(downloadIDs)(resp); err != nil {
		t.Fatalf("hook returned error: %v", err)
	}
	body := bodyOf(t, resp)

	if got := resp.Header.Get("Content-Length"); got != strconv.Itoa(len(body)) {
		t.Errorf("Content-Length header = %q, want %d", got, len(body))
	}
	if resp.ContentLength != int64(len(body)) {
		t.Errorf("ContentLength = %d, want %d", resp.ContentLength, len(body))
	}
	for _, h := range []string{"Etag", "Last-Modified"} {
		if v := resp.Header.Get(h); v != "" {
			t.Errorf("%s = %q, want it removed", h, v)
		}
	}
	if got := resp.Header.Get("Content-Type"); got != "text/html; charset=UTF-8" {
		t.Errorf("Content-Type = %q, want it unchanged", got)
	}
}

// TestDisableExtensionsIsIdempotent verifies running the hook on its own output
// changes nothing further.
//
// Why: a page can pass through more than one layer that applies the policy
// (an image that already disables the plugins, a second proxy). Repeats must
// not grow the list.
func TestDisableExtensionsIsIdempotent(t *testing.T) {
	first := htmlResponse(labFixture(t))
	if err := DisableExtensions(downloadIDs)(first); err != nil {
		t.Fatal(err)
	}
	once := bodyOf(t, first)

	second := htmlResponse(once)
	if err := DisableExtensions(downloadIDs)(second); err != nil {
		t.Fatal(err)
	}
	if twice := bodyOf(t, second); !bytes.Equal(once, twice) {
		t.Errorf("second pass changed the page")
	}
}

// TestDisableExtensionsMatchesHTMLContentTypes verifies the content-type check
// accepts the spellings JupyterLab and other servers use.
//
// Why: the stock server sends "text/html; charset=UTF-8"; matching only the
// bare string would skip every real page and the policy would never apply.
func TestDisableExtensionsMatchesHTMLContentTypes(t *testing.T) {
	for _, ct := range []string{"text/html", "text/html; charset=utf-8", "text/html; charset=UTF-8", "Text/HTML"} {
		t.Run(ct, func(t *testing.T) {
			resp := htmlResponse(labFixture(t))
			resp.Header.Set("Content-Type", ct)
			if err := DisableExtensions(downloadIDs)(resp); err != nil {
				t.Fatal(err)
			}
			if list := disabledOf(t, pageConfigOf(t, bodyOf(t, resp))); !reflect.DeepEqual(list, downloadIDs) {
				t.Errorf("disabledExtensions = %v, want %v", list, downloadIDs)
			}
		})
	}
}

// TestDisableExtensionsLeavesOtherResponsesAlone verifies responses that are
// not a plain, successful, reasonably sized JupyterLab page are passed through
// byte for byte with their headers intact, and without an error.
//
// Why: the hook sits in front of every page load. Failing open means a problem
// with the rewrite can only cost the policy, never the user's workspace (an
// error from the hook would become a 502). Skipping non-HTML, errors and
// encoded bodies also keeps the rewrite off data it cannot safely edit.
func TestDisableExtensionsLeavesOtherResponsesAlone(t *testing.T) {
	fixture := labFixture(t)
	oversize := append(append([]byte{}, fixture...), bytes.Repeat([]byte(" "), maxRewriteBodyBytes)...)

	tests := []struct {
		name  string
		body  []byte
		tweak func(*http.Response)
	}{
		{"json content type", fixture, func(r *http.Response) { r.Header.Set("Content-Type", "application/json") }},
		{"javascript content type", fixture, func(r *http.Response) { r.Header.Set("Content-Type", "application/javascript") }},
		{"no content type", fixture, func(r *http.Response) { r.Header.Del("Content-Type") }},
		{"404", fixture, func(r *http.Response) { r.StatusCode = http.StatusNotFound }},
		{"500", fixture, func(r *http.Response) { r.StatusCode = http.StatusInternalServerError }},
		{"redirect", fixture, func(r *http.Response) { r.StatusCode = http.StatusFound }},
		{"content encoded", fixture, func(r *http.Response) { r.Header.Set("Content-Encoding", "gzip") }},
		{"oversize with Content-Length", oversize, nil},
		{"oversize without Content-Length", oversize, func(r *http.Response) {
			r.Header.Del("Content-Length")
			r.ContentLength = -1
		}},
		{"no config tag", []byte(`<html><body>hello</body></html>`), nil},
		{"malformed config JSON", htmlWithConfig(`{not json`), nil},
		{"disabledExtensions wrong type", htmlWithConfig(`{"disabledExtensions":"a:b"}`), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := htmlResponse(tc.body)
			if tc.tweak != nil {
				tc.tweak(resp)
			}
			wantHeader := resp.Header.Clone()
			wantStatus, wantLen := resp.StatusCode, resp.ContentLength

			if err := DisableExtensions(downloadIDs)(resp); err != nil {
				t.Fatalf("hook returned error: %v", err)
			}
			if got := bodyOf(t, resp); !bytes.Equal(got, tc.body) {
				t.Errorf("body changed (%d bytes in, %d bytes out)", len(tc.body), len(got))
			}
			if !reflect.DeepEqual(resp.Header, wantHeader) {
				t.Errorf("headers = %v, want %v", resp.Header, wantHeader)
			}
			if resp.StatusCode != wantStatus || resp.ContentLength != wantLen {
				t.Errorf("status/length changed: %d/%d, want %d/%d", resp.StatusCode, resp.ContentLength, wantStatus, wantLen)
			}
		})
	}
}

// TestDisableExtensionsWithoutIDsIsNoop verifies an empty id list leaves the
// response untouched.
//
// Why: disabling nothing is the default configuration, so it must not change
// any response, including its headers.
func TestDisableExtensionsWithoutIDsIsNoop(t *testing.T) {
	fixture := labFixture(t)
	resp := htmlResponse(fixture)
	wantHeader := resp.Header.Clone()

	if err := DisableExtensions(nil)(resp); err != nil {
		t.Fatal(err)
	}
	if got := bodyOf(t, resp); !bytes.Equal(got, fixture) {
		t.Errorf("body changed")
	}
	if !reflect.DeepEqual(resp.Header, wantHeader) {
		t.Errorf("headers changed: %v", resp.Header)
	}
}

// TestDisableExtensionsEmptyBody verifies a response with no body (HEAD, 204)
// is accepted without error.
//
// Why: ReverseProxy hands every upstream response to the hook, and a nil or
// empty body must not cause a panic or a spurious 502.
func TestDisableExtensionsEmptyBody(t *testing.T) {
	resp := htmlResponse(nil)
	resp.Body = http.NoBody
	if err := DisableExtensions(downloadIDs)(resp); err != nil {
		t.Fatalf("hook returned error: %v", err)
	}
	if got := bodyOf(t, resp); len(got) != 0 {
		t.Errorf("body = %q, want empty", got)
	}
}

// TestDisableExtensionsReportsBodyReadErrors verifies a failure while reading
// the upstream body is returned, not swallowed.
//
// Why: once part of the body has been consumed we cannot serve the original
// page intact. Passing along a truncated page as if it were complete is worse
// than surfacing the error, which ReverseProxy turns into a bad-gateway
// response the user can retry.
func TestDisableExtensionsReportsBodyReadErrors(t *testing.T) {
	resp := htmlResponse(labFixture(t))
	resp.Body = io.NopCloser(io.MultiReader(strings.NewReader("<html>"), iotest.ErrReader(errors.New("connection reset"))))
	if err := DisableExtensions(downloadIDs)(resp); err == nil {
		t.Errorf("expected an error from a failing body read")
	}
}
