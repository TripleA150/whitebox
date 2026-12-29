package xray

import (
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/quyxishi/whitebox/internal/serial/xray/outbound"
	"github.com/quyxishi/whitebox/internal/serial/xray/outbound/extra"
	"github.com/quyxishi/whitebox/internal/serial/xray/outbound/protocol"
	"github.com/quyxishi/whitebox/internal/serial/xray/outbound/stream"
	"gopkg.in/ini.v1"
)

/*
	{
	  "version": {},
	  "log": {},
	  "api": {},
	  "dns": {},
	  "routing": {},
	  "policy": {},
	  "inbounds": [],
	  "outbounds": [],
	  "transport": {},
	  "stats": {},
	  "reverse": {},
	  "fakedns": {},
	  "metrics": {},
	  "observatory": {},
	  "burstObservatory": {}
	}
*/
type XrayConfig struct {
	Log       *LogConfig                 `json:"log,omitempty"`
	Outbounds []*outbound.OutboundConfig `json:"outbounds,omitempty"`
}

// decodeBody decodes links whose whole body is one base64 blob. The blob is cut at
// its first '/' by url.Parse, so the host alone is not enough
func decodeBody(url *url.URL) ([]byte, error) {
	return extra.DecodeBase64(url.Host + url.Path)
}

func (h *XrayConfig) Parse(url *url.URL) (out string, err error) {
	if url.Scheme == extra.SchemeHysteria2Short {
		url.Scheme = extra.SchemeHysteria2
	}

	con := extra.ConnectionExtra{
		URL:   url,
		Query: url.Query(),
	}

	switch url.Scheme {
	case extra.SchemeVmess:
		outer, err := decodeBody(url)
		if err != nil {
			return out, err
		}

		var inner map[string]any
		err = json.Unmarshal(outer, &inner)
		if err != nil {
			return out, err
		}

		con.VmessInner = &inner
	case extra.SchemeWireguard, extra.SchemeAmneziaWG:
		outer, err := decodeBody(url)
		if err != nil {
			return out, err
		}

		// same leniency as wg-quick: repeated keys add up, their case does not matter
		con.WireguardInner, err = ini.LoadSources(ini.LoadOptions{AllowShadows: true, Insensitive: true}, outer)
		if err != nil {
			return out, err
		}
	}

	conProtocol := url.Scheme
	switch conProtocol {
	case extra.SchemeShadowsocks:
		conProtocol = "shadowsocks"
	case extra.SchemeAmneziaWG:
		conProtocol = protocol.ProtocolAmneziaWG
	// Xray-core uses "hysteria" as protocol name for Hysteria2
	case extra.SchemeHysteria2:
		conProtocol = "hysteria"
	}

	outboundConfig := outbound.OutboundConfig{
		Tag:      "proxy",
		Protocol: conProtocol,
	}

	// *

	var protocolOutbound any
	switch url.Scheme {
	case extra.SchemeVmess:
		protocolOutbound, err = protocol.ParseVmessOutbound(&con)
	case extra.SchemeVless:
		protocolOutbound, err = protocol.ParseVlessOutbound(&con)
	case extra.SchemeTrojan:
		protocolOutbound, err = protocol.ParseTrojanOutbound(&con)
	case extra.SchemeShadowsocks:
		protocolOutbound, err = protocol.ParseShadowsocksOutbound(&con)
	case extra.SchemeWireguard:
		protocolOutbound = protocol.ParseWireguardOutbound(&con)
	case extra.SchemeAmneziaWG:
		protocolOutbound = protocol.ParseAmneziaWGOutbound(&con)
	case extra.SchemeHysteria2:
		protocolOutbound, err = protocol.ParseHysteria2Outbound(&con)
	default:
		return "", fmt.Errorf("unexpected schema: %s", url.Scheme)
	}

	if err != nil {
		return "", err
	}

	outboundConfig.Settings = &protocolOutbound

	// *

	stream, err := stream.ParseStreamConfig(&con)
	if err != nil {
		return "", err
	}

	outboundConfig.StreamSettings = &stream

	// *

	h.Outbounds = append(
		h.Outbounds,
		&outboundConfig,
		&outbound.OutboundConfig{Tag: "direct", Protocol: "freedom"},
	)

	outRaw, err := json.Marshal(h)
	if err != nil {
		return "", err
	}

	return string(outRaw), nil
}
