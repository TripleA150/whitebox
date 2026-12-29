package protocol

import (
	"net/netip"
	"slices"

	"github.com/quyxishi/whitebox/internal/serial/xray/outbound/extra"
)

/*
[Interface]
PrivateKey = SNnNN7Ixc3tzlXKaI4f86q28V3nxFKf3rchakxmgBls=
Address = 10.0.0.2/32
DNS = 1.1.1.1, 1.0.0.1
MTU = 1420

# -1
[Peer]
PublicKey = y617dCgM3X6lKDjpdt5aGcAZdNYnNOAp0S3jaTljfg0=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 1.2.3.4:27789
*/

/*
	{
	  "secretKey": "PRIVATE_KEY",
	  "address": ["10.0.0.2/32"],
	  "peers": [
	    {
	      "endpoint": "ENDPOINT_ADDR",
	      "publicKey": "PUBLIC_KEY",
	      "preSharedKey": "PRESHARED_KEY"
	    }
	  ],
	  "mtu": 1420,
	  "remoteDNS": ["1.1.1.1"]
	}
*/
type WireguardOutbound struct {
	SecretKey string           `json:"secretKey,omitempty"`
	Address   []string         `json:"address,omitempty"`
	Peers     []*WireguardPeer `json:"peers,omitempty"`
	MTU       int              `json:"mtu,omitempty"`
	RemoteDNS []string         `json:"remoteDNS,omitempty"`
}

type WireguardPeer struct {
	Endpoint     string `json:"endpoint,omitempty"`
	PublicKey    string `json:"publicKey,omitempty"`
	PreSharedKey string `json:"preSharedKey,omitempty"`
}

func ParseWireguardOutbound(con *extra.ConnectionExtra) WireguardOutbound {
	iface, peer := con.WireguardInner.Section("Interface"), con.WireguardInner.Section("Peer")

	var dns []string
	for _, v := range iface.Key("DNS").StringsWithShadows(",") {
		// wg-quick also allows search domains here
		if _, err := netip.ParseAddr(v); err == nil {
			dns = append(dns, v)
		}
	}

	addresses := slices.DeleteFunc(iface.Key("Address").StringsWithShadows(","), func(v string) bool { return v == "" })

	return WireguardOutbound{
		SecretKey: iface.Key("PrivateKey").String(),
		Address:   addresses,
		Peers: []*WireguardPeer{
			{
				Endpoint:     peer.Key("Endpoint").String(),
				PublicKey:    peer.Key("PublicKey").String(),
				PreSharedKey: peer.Key("PresharedKey").String(),
			},
		},
		MTU:       iface.Key("MTU").MustInt(1420),
		RemoteDNS: dns,
	}
}
