package stream

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/quyxishi/whitebox/internal/serial/xray/outbound/extra"
)

const (
	NETWORK_TCP         string = "tcp"
	NETWORK_RAW         string = "raw"
	NETWORK_MKCP        string = "kcp"
	NETWORK_WEBSOCKET   string = "ws"
	NETWORK_GRPC        string = "grpc"
	NETWORK_HTTPUPGRADE string = "httpupgrade"
	NETWORK_XHTTP       string = "xhttp"
	NETWORK_SPLITHTTP   string = "splithttp" // former name of xhttp

	SECURITY_TLS     string = "tls"
	SECURITY_REALITY string = "reality"
)

/* https://xtls.github.io/config/transport.html#streamsettingsobject */
type StreamConfig struct {
	Network  string `json:"network,omitempty"`
	Security string `json:"security,omitempty"`

	RawSettings         *RawConfig           `json:"rawSettings,omitempty"`
	TlsSettings         *TlsConfig           `json:"tlsSettings,omitempty"`
	XhttpSettings       *XhttpConfig         `json:"xhttpSettings,omitempty"`
	RealitySettings     *RealityConfig       `json:"realitySettings,omitempty"`
	GrpcSettings        *GrpcConfig          `json:"grpcSettings,omitempty"`
	WsSettings          *WsConfig            `json:"wsSettings,omitempty"`
	HttpupgradeSettings *HttpUpgradeSettings `json:"httpupgradeSettings,omitempty"`
	KcpSettings         *KcpConfig           `json:"kcpSettings,omitempty"`
	HysteriaSettings    *HysteriaSettings    `json:"hysteriaSettings,omitempty"`

	// todo! declare as own structure
	FinalMask map[string]any `json:"finalmask,omitempty"`

	// todo! sockopt
}

// jsonParam decodes a query parameter that carries a json object. A value that is
// still escaped was encoded twice by whoever generated the link
func jsonParam(query url.Values, key string) (map[string]any, error) {
	raw := query.Get(key)

	if strings.HasPrefix(raw, "%") {
		var err error
		if raw, err = url.QueryUnescape(raw); err != nil {
			return nil, fmt.Errorf("query=%s contains not valid url-encoded data: %v", key, err)
		}
	}

	out := map[string]any{}
	if raw == "" {
		return out, nil
	}

	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("query=%s contains not valid json object: %v", key, err)
	}
	if out == nil {
		return nil, fmt.Errorf("query=%s must be a json object, got null", key)
	}

	return out, nil
}

func salamanderMask(password string) map[string]any {
	return map[string]any{
		"udp": []any{
			map[string]any{
				"type":     "salamander",
				"settings": map[string]string{"password": password},
			},
		},
	}
}

func rawHeader(query url.Values) *RawHeader {
	header := &RawHeader{HeaderType: cmp.Or(query.Get("headerType"), "none")}
	if header.HeaderType != "http" {
		return header
	}

	header.Request = &RawRequest{Path: strings.Split(cmp.Or(query.Get("path"), "/"), ",")}
	if host := query.Get("host"); host != "" {
		header.Request.Headers = map[string][]string{"Host": strings.Split(host, ",")}
	}
	return header
}

// mkcpMasks spells headerType and seed as the pair of masks they are on the wire. One
// mkcp-legacy mask takes either of them, and drops the seed when given both. The header
// comes last because it is the outermost
func mkcpMasks(header, seed string) map[string]any {
	mask := func(header, value string) any {
		return map[string]any{
			"type":     "mkcp-legacy",
			"settings": map[string]string{"header": header, "value": value},
		}
	}

	masks := []any{mask("", seed)}
	if header != "" && header != "none" {
		masks = append(masks, mask(header, ""))
	}
	return map[string]any{"udp": masks}
}

func ParseStreamConfig(con *extra.ConnectionExtra) (out StreamConfig, err error) {
	query := con.Query

	switch con.URL.Scheme {
	case extra.SchemeVmess:
		if con.VmessInner == nil {
			return StreamConfig{}, errors.New("extra.ConnectionExtra.VmessInner is nil")
		}
		inner := *con.VmessInner

		mid := url.Values(map[string][]string{
			"type":        {extra.GetOrDefault[string, string](inner, "net")},
			"security":    {extra.GetOrDefault[string, string](inner, "tls")},
			"sni":         {extra.GetOrDefault[string, string](inner, "sni")},
			"fp":          {extra.GetOr(inner, "fp", "chrome")},
			"alpn":        {extra.GetOrDefault[string, string](inner, "alpn")},
			"headerType":  {extra.GetOr(inner, "type", "none")},
			"path":        {extra.GetOr(inner, "path", "/")},
			"host":        {extra.GetOrDefault[string, string](inner, "host")},
			"seed":        {extra.GetOrDefault[string, string](inner, "path")},
			"serviceName": {extra.GetOrDefault[string, string](inner, "path")},
		})
		query = mid
	case extra.SchemeTrojan:
		// trojan is defined over tls, so links commonly leave security out
		if !query.Has("security") {
			query.Set("security", SECURITY_TLS)
		}
	case extra.SchemeWireguard, extra.SchemeAmneziaWG:
		return StreamConfig{}, nil
	case extra.SchemeHysteria2:
		pin := cmp.Or(query.Get("pcs"), query.Get("pinSHA256"))

		out = StreamConfig{
			Network:  "hysteria",
			Security: SECURITY_TLS,
			HysteriaSettings: &HysteriaSettings{
				Auth:    con.Secret(),
				Version: 2,
			},
			// without sni xray falls back to the server address
			TlsSettings: &TlsConfig{
				// refused by xray with an explanation, unless there is a pin to check
				AllowInsecure:        query.Get("insecure") == "1" && pin == "",
				Alpn:                 []string{"h3"},
				Fingerprint:          "chrome",
				SNI:                  query.Get("sni"),
				PinnedPeerCertSha256: pin,
				VerifyPeerCertByName: query.Get("vcn"),
			},
		}

		switch {
		case query.Get("fm") != "":
			if out.FinalMask, err = jsonParam(query, "fm"); err != nil {
				return StreamConfig{}, err
			}
		case query.Get("obfs") == "salamander":
			out.FinalMask = salamanderMask(query.Get("obfs-password"))
		case query.Get("obfs") != "":
			return StreamConfig{}, fmt.Errorf("unsupported hysteria2 obfs: %s", query.Get("obfs"))
		}

		return out, nil
	}

	out = StreamConfig{
		Network:  query.Get("type"),
		Security: query.Get("security"),
	}

	// todo! rawSettings parse

	switch out.Network {
	case NETWORK_TCP, NETWORK_RAW:
		out.RawSettings = &RawConfig{
			Header: rawHeader(query),
		}
	case NETWORK_MKCP:
		out.KcpSettings = &KcpConfig{
			MTU:              1350,
			TTI:              50,
			UplinkCapacity:   12,
			DownlinkCapacity: 100,
			Congestion:       false,
			ReadBufferSize:   2,
			WriteBufferSize:  2,
		}

		out.FinalMask = mkcpMasks(query.Get("headerType"), query.Get("seed"))
	case NETWORK_WEBSOCKET:
		out.WsSettings = &WsConfig{
			Path:    query.Get("path"),
			Host:    query.Get("host"),
			Headers: map[string]string{},
		}
	case NETWORK_GRPC:
		out.GrpcSettings = &GrpcConfig{
			ServiceName:         query.Get("serviceName"),
			Authority:           query.Get("authority"),
			MultiMode:           query.Get("mode") == "multi",
			IdleTimeout:         60,
			HealthCheckTimeout:  20,
			PermitWithoutStream: false,
			InitialWindowsSize:  0,
		}
	case NETWORK_HTTPUPGRADE:
		out.HttpupgradeSettings = &HttpUpgradeSettings{
			Path: query.Get("path"),
			Host: query.Get("host"),
		}
	case NETWORK_XHTTP, NETWORK_SPLITHTTP:
		xhttpExtra, err := jsonParam(query, "extra")
		if err != nil {
			return StreamConfig{}, err
		}

		out.XhttpSettings = &XhttpConfig{
			Path:  cmp.Or(query.Get("path"), "/"),
			Host:  query.Get("host"),
			Mode:  query.Get("mode"),
			Extra: xhttpExtra,
		}

		// whitebox is a prober, and xray instances are now reused across probes,
		// so an xmux client would otherwise be kept for xray's default 600-900
		// requests / ~30min - hiding handshake-level regressions (rotated reality
		// keys, expired certs, dns changes) for that whole window.
		//
		// retiring the client after a single request makes the next probe build
		// a fresh transport connection, while the dialer's cache stays at one
		// entry per config. an explicit xmux from the uri always wins
		if _, ok := out.XhttpSettings.Extra["xmux"]; !ok {
			out.XhttpSettings.Extra["xmux"] = map[string]any{"hMaxRequestTimes": 1}
		}
	}

	switch out.Security {
	case SECURITY_TLS:
		var alpn []string
		if v := query.Get("alpn"); v != "" {
			alpn = strings.Split(v, ",")
		}

		out.TlsSettings = &TlsConfig{
			AllowInsecure: query.Get("allowInsecure") == "1" && query.Get("pcs") == "",
			SNI:           query.Get("sni"),
			Alpn:          alpn,
			Fingerprint:   query.Get("fp"),
			EchConfigList: query.Get("ech"),

			PinnedPeerCertSha256: query.Get("pcs"),
			VerifyPeerCertByName: query.Get("vcn"),
		}
	case SECURITY_REALITY:
		out.RealitySettings = &RealityConfig{
			SNI:           query.Get("sni"),
			Fingerprint:   query.Get("fp"),
			Show:          false,
			PublicKey:     query.Get("pbk"),
			ShortId:       query.Get("sid"),
			SpiderX:       cmp.Or(query.Get("spx"), "/"),
			Mldsa65Verify: query.Get("pqv"),
		}
	}

	return out, nil
}
