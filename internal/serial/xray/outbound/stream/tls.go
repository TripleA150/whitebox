package stream

/*
	"tlsSettings": {
		"allowInsecure": false,
		"serverName": "google.com",
		"alpn": [
			"h2",
			"http/1.1"
		],
		"fingerprint": "chrome"
	},
*/
type TlsConfig struct {
	AllowInsecure bool     `json:"allowInsecure,omitempty"`
	SNI           string   `json:"serverName,omitempty"`
	Alpn          []string `json:"alpn,omitempty"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
	EchConfigList string   `json:"echConfigList,omitempty"`

	// Replacements of allowInsecure: sha256 of the certificate, names to accept
	PinnedPeerCertSha256 string `json:"pinnedPeerCertSha256,omitempty"`
	VerifyPeerCertByName string `json:"verifyPeerCertByName,omitempty"`
}
