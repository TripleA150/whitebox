package stream

/*
	"xhttpSettings": {
		"path": "/",
		"host": "google.com",
		"mode": "stream-up"
	},
*/
type XhttpConfig struct {
	Path  string         `json:"path,omitempty"`
	Host  string         `json:"host,omitempty"`
	Mode  string         `json:"mode,omitempty"`
	Extra map[string]any `json:"extra,omitempty"`
}
