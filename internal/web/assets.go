package web

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"strings"
)

// assetHashes maps each file under static/ (by its path below static/) to a
// short hash of its content. Pages link the assets with the hash in the URL
// (see assetURL), so a new version of a file gets a new URL and browsers and
// proxies never serve a stale copy after an update.
var assetHashes = hashAssets()

func hashAssets() map[string]string {
	m := map[string]string{}
	static, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	err = fs.WalkDir(static, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(static, p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		m[p] = hex.EncodeToString(sum[:])[:10]
		return nil
	})
	if err != nil {
		panic(err)
	}
	return m
}

// assetURL returns the URL of a static file, versioned by its content.
func assetURL(p string) string {
	if h, ok := assetHashes[p]; ok {
		return "/static/" + p + "?v=" + h
	}
	return "/static/" + p
}

// staticHandler serves the static files. A request carrying the file's
// current hash may be cached for good; any other (an unversioned URL, or a
// hash from an older version) must be revalidated, so no cache keeps the
// wrong content under a URL. The ETag makes revalidation a cheap 304.
func staticHandler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		hash, ok := assetHashes[p]
		if ok {
			w.Header().Set("ETag", `"`+hash+`"`)
		}
		if ok && r.URL.Query().Get("v") == hash {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		h.ServeHTTP(w, r)
	})
}
