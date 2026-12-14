package gate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"time"

	"github.com/RobinGru/caddy_protector/v2/internal/hashwx"
	"github.com/RobinGru/caddy_protector/v2/internal/widget"
)

const (
	// WASMName is the asset name of the hashwx WebAssembly module.
	WASMName = "hashwx.wasm"
	// LicenseName is the asset name of the LGPL notice for the module.
	LicenseName = "hashwx.LICENSE.txt"
)

type asset struct {
	contentType string
	data        []byte
	hash        string // 16 hex characters of SHA-256, used as ?v= and ETag
}

func loadAssets() (map[string]asset, error) {
	assets := make(map[string]asset)
	for _, name := range widget.Names() {
		if name == widget.TemplateName {
			continue // server-side only
		}
		a, err := widget.Get(name)
		if err != nil {
			return nil, err
		}
		assets[name] = asset{contentType: a.ContentType, data: a.Data, hash: a.Hash}
	}
	wasm := hashwx.WASM()
	sum := sha256.Sum256(wasm)
	assets[WASMName] = asset{contentType: "application/wasm", data: wasm, hash: hex.EncodeToString(sum[:])[:16]}
	license := hashwx.License()
	sum = sha256.Sum256(license)
	assets[LicenseName] = asset{contentType: "text/plain; charset=utf-8", data: license, hash: hex.EncodeToString(sum[:])[:16]}
	return assets, nil
}

// AssetURL returns the prefixed URL of an asset with its content-hash query.
func (g *Gate) AssetURL(name string) string {
	if a, ok := g.assets[name]; ok {
		return g.prefix + name + "?v=" + a.hash
	}
	return g.prefix + name
}

func (g *Gate) serveAsset(w http.ResponseWriter, r *http.Request, name string) {
	a, ok := g.assets[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "HTTP-Methode nicht erlaubt", http.StatusMethodNotAllowed)
		return
	}
	h := w.Header()
	h.Set("Content-Type", a.contentType)
	h.Set("ETag", `"`+a.hash+`"`)
	h.Set("X-Content-Type-Options", "nosniff")
	if r.URL.Query().Get("v") == a.hash {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		// ES modules import each other without ?v=, so they must revalidate.
		h.Set("Cache-Control", "no-cache")
	}
	// ServeContent handles If-None-Match and HEAD.
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(a.data))
}
