package web

import (
	"embed"
	"html/template"
	"io/fs"
)

//go:embed static/* templates/*.html
var embeddedFS embed.FS

type staticAsset struct {
	embedPath   string
	contentType string
}

var staticAssets = map[string]staticAsset{
	"/styles.css":  {embedPath: "static/styles.css", contentType: "text/css"},
	"/app.js":      {embedPath: "static/app.js", contentType: "text/javascript"},
	"/favicon.svg": {embedPath: "static/favicon.svg", contentType: "image/svg+xml"},
}

// ParseTemplates compiles all 29 embedded Go html/template files with the
// canonical 15-function FuncMap.
func ParseTemplates() (*template.Template, error) {
	return parseTemplatesFS(embeddedFS)
}

func parseTemplatesFS(fsys fs.FS) (*template.Template, error) {
	return template.New("").Funcs(TemplateFuncs()).ParseFS(fsys, "templates/*.html")
}

func readStaticAsset(urlPath string) ([]byte, string, bool) {
	asset, ok := staticAssets[urlPath]
	if !ok {
		return nil, "", false
	}
	data, err := embeddedFS.ReadFile(asset.embedPath)
	if err != nil {
		return nil, "", false
	}
	return data, asset.contentType, true
}
