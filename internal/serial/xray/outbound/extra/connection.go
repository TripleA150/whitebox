package extra

import (
	"net/url"

	"gopkg.in/ini.v1"
)

type ConnectionExtra struct {
	URL            *url.URL
	Query          url.Values
	VmessInner     *map[string]any
	WireguardInner *ini.File
}

// Secret returns the percent-decoded userinfo, including everything after the
// first colon: trojan and hysteria2 passwords may contain one
func (h *ConnectionExtra) Secret() string {
	secret := h.URL.User.Username()
	if rest, ok := h.URL.User.Password(); ok {
		secret += ":" + rest
	}
	return secret
}
