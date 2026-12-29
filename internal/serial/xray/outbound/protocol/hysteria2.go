package protocol

import (
	"cmp"
	"strconv"

	"github.com/quyxishi/whitebox/internal/serial/xray/outbound/extra"
)

/*
	{
		"address": "1.2.3.4",
		"port": 443,
		"version": 2
	}
*/
type Hysteria2Outbound struct {
	Address string `json:"address,omitempty"`
	Port    int    `json:"port,omitempty"`
	Version int    `json:"version,omitempty"`
}

func ParseHysteria2Outbound(con *extra.ConnectionExtra) (out Hysteria2Outbound, err error) {
	// the port is optional in hysteria2 links
	port, err := strconv.Atoi(cmp.Or(con.URL.Port(), "443"))
	if err != nil {
		return out, err
	}

	out = Hysteria2Outbound{
		Address: con.URL.Hostname(),
		Port:    port,
		Version: 2,
	}

	return out, nil
}
