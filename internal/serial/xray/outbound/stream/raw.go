package stream

/*
	{
		"acceptProxyProtocol": false,
		"header": {
			"type": "none"
		}
	}
*/
type RawConfig struct {
	AcceptProxyProtocol bool       `json:"acceptProxyProtocol,omitempty"`
	Header              *RawHeader `json:"header,omitempty"`
}

type RawHeader struct {
	HeaderType string      `json:"type,omitempty"`
	Request    *RawRequest `json:"request,omitempty"`
}

// RawRequest is the http request that a header of type http pretends to be
type RawRequest struct {
	Path    []string            `json:"path,omitempty"`
	Headers map[string][]string `json:"headers,omitempty"`
}
