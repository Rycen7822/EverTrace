package web

import "embed"

//go:embed static/* templates/index.html
var embeddedFS embed.FS

type staticAsset struct {
	embedPath   string
	contentType string
}

var staticAssets = map[string]staticAsset{
	"/":            {embedPath: "templates/index.html", contentType: "text/html; charset=utf-8"},
	"/styles.css":  {embedPath: "static/styles.css", contentType: "text/css; charset=utf-8"},
	"/app.js":      {embedPath: "static/app.js", contentType: "text/javascript; charset=utf-8"},
	"/favicon.svg": {embedPath: "static/favicon.svg", contentType: "image/svg+xml"},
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
