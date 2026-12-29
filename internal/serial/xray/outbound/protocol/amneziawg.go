package protocol

import (
	"strings"

	"github.com/quyxishi/whitebox/internal/serial/xray/outbound/extra"
)

// ProtocolAmneziaWG marks an outbound that whitebox dials itself through
// amneziawg-go: xray-core has no amneziawg support and ignores its parameters
const ProtocolAmneziaWG = "amneziawg"

/*
[Interface]
PrivateKey = SNnNN7Ixc3tzlXKaI4f86q28V3nxFKf3rchakxmgBls=
Address = 10.0.0.2/32
DNS = 1.1.1.1, 1.0.0.1
MTU = 1420
Jc = 3
Jmin = 50
Jmax = 1000
S1 = 20
S2 = 78
H1 = 39131278
H2 = 832138185
H3 = 1436957857
H4 = 1635877746

[Peer]
PublicKey = y617dCgM3X6lKDjpdt5aGcAZdNYnNOAp0S3jaTljfg0=
PresharedKey = fbDzRFA/PGH05Uwl9EFcI42F8KABRpSKoqS+Xv2qOl8=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 1.2.3.4:27789
*/

// amneziaKeys maps [Interface] keys onto the device settings of amneziawg-go.
// https://github.com/amnezia-vpn/amneziawg-go#configuration
var amneziaKeys = map[string]string{
	"Jc":   "jc",
	"Jmin": "jmin",
	"Jmax": "jmax",
	"S1":   "s1",
	"S2":   "s2",
	"S3":   "s3",
	"S4":   "s4",
	"H1":   "h1",
	"H2":   "h2",
	"H3":   "h3",
	"H4":   "h4",
	"I1":   "i1",
	"I2":   "i2",
	"I3":   "i3",
	"I4":   "i4",
	"I5":   "i5",

	"HeaderProtectionKey":    "header_protection_key",
	"ContentPaddingAddition": "content_padding_addition",
	"RekeyAfterTime":         "rekey_after_time",
	"RekeyTimeout":           "rekey_timeout",
	"RejectAfterTime":        "reject_after_time",
	"KeepaliveTimeout":       "keepalive_timeout",
	"MaxHandshakeAttempts":   "max_handshake_attempts",
	"RandomTrailers":         "random_trailers",
	"DisableCookies":         "disable_cookies",
}

// AmneziaWGOutbound is a wireguard outbound plus the obfuscation parameters,
// keyed by their amneziawg-go names
type AmneziaWGOutbound struct {
	WireguardOutbound
	Params map[string]string `json:"params,omitempty"`
}

// ParseAmneziaWGOutbound parses AmneziaWG config from ini file format
func ParseAmneziaWGOutbound(con *extra.ConnectionExtra) AmneziaWGOutbound {
	params := map[string]string{}
	for _, key := range con.WireguardInner.Section("Interface").Keys() {
		for name, param := range amneziaKeys {
			if strings.EqualFold(key.Name(), name) && key.String() != "" {
				params[param] = key.String()
			}
		}
	}

	return AmneziaWGOutbound{
		WireguardOutbound: ParseWireguardOutbound(con),
		Params:            params,
	}
}
