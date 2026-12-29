package stream

/*
	"httpupgradeSettings": {
		"path": "/ww",
		"host": "host"
	}
*/
type HttpUpgradeSettings struct {
	Path string `json:"path,omitempty"`
	Host string `json:"host,omitempty"`
}
