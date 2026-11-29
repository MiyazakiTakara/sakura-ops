package httpserver

import (
	"io/fs"
	"path"
	"strings"
)

// cleanAssetPath converts a decoded request path into a name valid for an
// fs.FS rooted at the site root. It is deliberately strict: anything that could
// be a traversal or hidden file is rejected rather than normalised away.
// The empty path and "/" map to "index.html".
func cleanAssetPath(urlPath string) (string, bool) {
	if !strings.HasPrefix(urlPath, "/") {
		return "", false
	}
	if strings.ContainsAny(urlPath, "\x00\\") {
		return "", false
	}
	for _, seg := range strings.Split(urlPath, "/") {
		if seg == ".." || (strings.HasPrefix(seg, ".") && seg != "") {
			return "", false // traversal and dotfiles (.gitkeep, .well-known, ...)
		}
	}
	name := strings.TrimPrefix(path.Clean(urlPath), "/")
	if name == "" {
		name = "index.html"
	}
	if !fs.ValidPath(name) {
		return "", false
	}
	return name, true
}

// isReserved reports whether the first path segment belongs to the server and
// must never be answered with the SPA fallback.
func isReserved(urlPath string) bool {
	first := strings.TrimPrefix(urlPath, "/")
	if i := strings.IndexByte(first, '/'); i >= 0 {
		first = first[:i]
	}
	return strings.EqualFold(first, "api") || strings.EqualFold(first, "healthz") || strings.EqualFold(first, "readyz")
}

// assetPrefix is the only directory the web build serves static assets from. Everything below
// it is an asset: a missing file there is a real 404, never HTML.
const assetPrefix = "_app/"

// rootFiles is the explicit allowlist of static files that may live at the site root. A missing
// one is a real 404 (a crawler or browser asking for /robots.txt or /favicon.ico must not get the
// application shell); a file that is present is served. index.html is not listed: it is the
// application shell itself and is answered as a route.
var rootFiles = map[string]struct{}{
	"favicon.ico": {}, "favicon.svg": {}, "favicon.png": {},
	"robots.txt": {}, "manifest.webmanifest": {},
}

// assetKind says how a cleaned path is answered.
type assetKind int

const (
	// kindRoute: an application route. The SPA shell answers it, whatever its last segment
	// looks like (task and host identifiers such as web.css or linux.facts.json are routes).
	kindRoute assetKind = iota
	// kindAsset: a static asset (under _app/ or an allowlisted root file): served when it exists,
	// 404 when it does not.
	kindAsset
)

// classify decides, from the name alone and never from the file system or an extension, whether a
// path is a static asset or an application route. Files in the embedded FS that are neither under
// _app/ nor allowlisted are never served by name.
func classify(name string) assetKind {
	if name == strings.TrimSuffix(assetPrefix, "/") || strings.HasPrefix(name, assetPrefix) {
		return kindAsset
	}
	if _, ok := rootFiles[name]; ok {
		return kindAsset
	}
	return kindRoute
}
