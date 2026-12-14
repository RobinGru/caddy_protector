// Package widget embeds the browser assets of the built-in challenge page:
// the widget's ES modules, the stylesheet and the default page
// template. It only provides bytes, content types and cache-busting hashes;
// serving them is up to the caller.
package widget

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"path"
)

//go:embed assets/*
var assets embed.FS

// Names of assets the server must know specifically.
const (
	// ScriptName is the entry module (<script type="module">).
	ScriptName = "widget.js"
	// WorkerName is the module worker entry.
	WorkerName   = "worker.js"
	StyleName    = "widget.css"
	TemplateName = "challenge_template.html"
)

// Asset is an embedded file with its content type and a stable content hash.
type Asset struct {
	Name        string
	ContentType string
	Data        []byte
	// Hash is the first 16 hex characters of the SHA-256 of Data, suitable
	// as a ?v= cache-busting query value.
	Hash string
}

var contentTypes = map[string]string{
	".js":   "text/javascript; charset=utf-8",
	".css":  "text/css; charset=utf-8",
	".html": "text/html; charset=utf-8",
}

// Get returns the named embedded asset (a flat file name inside assets/).
func Get(name string) (Asset, error) {
	ct, ok := contentTypes[path.Ext(name)]
	if !ok || name != path.Base(name) {
		return Asset{}, fmt.Errorf("unknown widget asset %q", name)
	}
	data, err := assets.ReadFile("assets/" + name)
	if err != nil {
		return Asset{}, fmt.Errorf("unknown widget asset %q: %w", name, err)
	}
	sum := sha256.Sum256(data)
	return Asset{Name: name, ContentType: ct, Data: data, Hash: hex.EncodeToString(sum[:])[:16]}, nil
}

// Names lists all embedded assets, sorted. The JavaScript modules import each
// other by relative URL (without ?v=), so a server must serve every ".js"
// and ".css" name from the same prefix, ideally with ETag = Hash and
// "Cache-Control: no-cache" for the modules.
func Names() []string {
	entries, err := assets.ReadDir("assets")
	if err != nil {
		panic(err) // embedded FS; cannot fail at runtime
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}
