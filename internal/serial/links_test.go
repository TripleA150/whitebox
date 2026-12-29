package serial_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/quyxishi/whitebox/internal/serial"
	"github.com/xtls/xray-core/core"
)

const vmessBody = `{"v":"2","ps":"???>>>","add":"1.2.3.4","port":"443","id":"b7522c89-1810-47e6-a103-b425286da3bc","net":"tcp","tls":"none"}`

const wireguardIni = `[Interface]
PrivateKey = SNnNN7Ixc3tzlXKaI4f86q28V3nxFKf3rchakxmgBls=
Address = 10.0.0.2/32, fd00::2/128
DNS = 1.1.1.1, corp.example

[Peer]
PublicKey = y617dCgM3X6lKDjpdt5aGcAZdNYnNOAp0S3jaTljfg0=
PresharedKey = fbDzRFA/PGH05Uwl9EFcI42F8KABRpSKoqS+Xv2qOl8=
Endpoint = 1.2.3.4:27789`

const repeatedIni = `[interface]
privatekey = SNnNN7Ixc3tzlXKaI4f86q28V3nxFKf3rchakxmgBls=
Address = 10.0.0.2/32
Address = fd00::2/128

[Peer]
PublicKey = y617dCgM3X6lKDjpdt5aGcAZdNYnNOAp0S3jaTljfg0=
PreSharedKey = fbDzRFA/PGH05Uwl9EFcI42F8KABRpSKoqS+Xv2qOl8=
Endpoint = 1.2.3.4:27789`

// TestParseURI_LinkVariants covers spellings that real link generators emit
func TestParseURI_LinkVariants(t *testing.T) {
	std, rawURL := base64.StdEncoding.EncodeToString, base64.RawURLEncoding.EncodeToString

	if !strings.Contains(std([]byte(vmessBody)), "/") {
		t.Fatal("fixture is meant to contain a slash once encoded")
	}

	const vless = "vless://b7522c89-1810-47e6-a103-b425286da3bc@10.0.0.1:443?"
	pin := strings.Repeat("ab", 32)

	tests := []struct{ name, uri, want string }{
		{"vmess string port and slash in base64", "vmess://" + std([]byte(vmessBody)), `"port":443`},
		{"vmess unpadded url-safe base64", "vmess://" + rawURL([]byte(vmessBody)), `"port":443`},
		{"ss colon in password", "ss://" + rawURL([]byte("aes-256-gcm:a:b:c")) + "@1.2.3.4:443", `"password":"a:b:c"`},
		{"ss padded base64", "ss://" + std([]byte("aes-256-gcm:pw")) + "@1.2.3.4:443", `"password":"pw"`},
		{"ss plain userinfo", "ss://aes-256-gcm:p%2Fw@1.2.3.4:443", `"password":"p/w"`},
		{"trojan escaped password", "trojan://p%40ss%3Aw@1.2.3.4:443?sni=example.com", `"password":"p@ss:w"`},
		{"trojan defaults to tls", "trojan://pw@1.2.3.4:443?sni=example.com", `"security":"tls"`},
		{"wireguard several addresses", "wireguard://" + std([]byte(wireguardIni)), `"address":["10.0.0.2/32","fd00::2/128"]`},
		{"wireguard preshared key", "wireguard://" + std([]byte(wireguardIni)), `"preSharedKey":"fbDzRFA/PGH05Uwl9EFcI42F8KABRpSKoqS+Xv2qOl8="`},
		{"wireguard search domain is not a dns server", "wireguard://" + std([]byte(wireguardIni)), `"remoteDNS":["1.1.1.1"]`},
		{"wireguard repeated and oddly spelled keys", "wireguard://" + std([]byte(repeatedIni)), `"address":["10.0.0.2/32","fd00::2/128"],"peers":[{"endpoint":"1.2.3.4:27789","publicKey":"y617dCgM3X6lKDjpdt5aGcAZdNYnNOAp0S3jaTljfg0=","preSharedKey":"fbDzRFA/PGH05Uwl9EFcI42F8KABRpSKoqS+Xv2qOl8="`},
		{"tcp http header", vless + "type=tcp&headerType=http&host=a.example,b.example&path=/x", `"header":{"type":"http","request":{"path":["/x"],"headers":{"Host":["a.example","b.example"]}}}`},
		{"kcp header and seed", vless + "type=kcp&headerType=dtls&seed=s", `"udp":[{"settings":{"header":"","value":"s"},"type":"mkcp-legacy"},{"settings":{"header":"dtls","value":""},"type":"mkcp-legacy"}]`},
		{"grpc authority", vless + "type=grpc&authority=a.example", `"authority":"a.example"`},
		{"splithttp is xhttp", vless + "type=splithttp&path=/x", `"xhttpSettings":{"path":"/x"`},
		{"certificate pin and name", vless + "type=tcp&security=tls&allowInsecure=1&vcn=a.example&pcs=" + pin, `"pinnedPeerCertSha256":"` + pin + `","verifyPeerCertByName":"a.example"`},
		{"hysteria2 pin", "hy2://pw@1.2.3.4?insecure=1&pinSHA256=" + pin, `"pinnedPeerCertSha256":"` + pin + `"`},
		{"percent sign in name", vless + "type=tcp#50% off", `"email":"50% off"`},
		{"escaped name", vless + "type=tcp#a%20b", `"email":"a b"`},
		{"hysteria2 user and password", "hysteria2://user:pass@1.2.3.4:443", `"auth":"user:pass"`},
		{"hysteria2 short scheme without port", "hy2://pw@1.2.3.4", `"port":443`},
		{"hysteria2 obfs", "hy2://pw@1.2.3.4?obfs=salamander&obfs-password=a%2Bb", `"password":"a+b"`},
		{"hysteria2 plus sign in fm", "hy2://pw@1.2.3.4?fm=%7B%22udp%22%3A%5B%7B%22type%22%3A%22salamander%22%2C%22settings%22%3A%7B%22password%22%3A%22a%2Bb%22%7D%7D%5D%7D", `"password":"a+b"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := serial.ParseURI(tt.uri, &serial.ParseParams{})
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if !strings.Contains(out, tt.want) {
				t.Errorf("generated config is missing %s:\n%s", tt.want, out)
			}
			if _, err := core.LoadConfig("json", strings.NewReader(out)); err != nil {
				t.Errorf("xray rejected the config: %v", err)
			}
		})
	}
}

// TestParseURI_Malformed asserts broken links are errors rather than panics, and
// that the error does not repeat the credentials
func TestParseURI_Malformed(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString

	for name, uri := range map[string]string{
		"vmess without address": "vmess://" + enc([]byte(`{"id":"s3cret","port":443}`)),
		"vmess without port":    "vmess://" + enc([]byte(`{"add":"1.2.3.4","id":"s3cret"}`)),
		"vmess not json":        "vmess://" + enc([]byte(`s3cret`)),
		"ss without password":   "ss://" + enc([]byte("s3cret")) + "@1.2.3.4:443",
		"xhttp null extra":      "vless://s3cret@1.2.3.4:443?type=xhttp&security=tls&extra=null",
		"unescaped host":        "vless://s3cret@bad host:443",
		"ss plugin":             "ss://" + enc([]byte("aes-256-gcm:s3cret")) + "@1.2.3.4:443/?plugin=obfs-local",
		"unknown hysteria obfs": "hy2://s3cret@1.2.3.4?obfs=other",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := serial.ParseURI(uri, &serial.ParseParams{})
			if err == nil {
				t.Fatal("expected an error")
			}
			if strings.Contains(err.Error(), "s3cret") {
				t.Errorf("error leaks the credentials: %v", err)
			}
		})
	}
}

// TestParseURI_InsecureIsRefused asserts a skipped certificate check, which xray-core
// dropped, is reported instead of turning into a tls failure on every probe
func TestParseURI_InsecureIsRefused(t *testing.T) {
	for _, uri := range []string{
		"hy2://pw@1.2.3.4?insecure=1",
		"vless://b7522c89-1810-47e6-a103-b425286da3bc@1.2.3.4:443?type=tcp&security=tls&allowInsecure=1",
	} {
		out, err := serial.ParseURI(uri, &serial.ParseParams{})
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if _, err := core.LoadConfig("json", strings.NewReader(out)); err == nil || !strings.Contains(err.Error(), "allowInsecure") {
			t.Errorf("%s: err = %v, want one that names allowInsecure", uri, err)
		}
	}
}

func TestParseSubscriptionURI(t *testing.T) {
	status, body := http.StatusOK, ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()

	const users = `[{"id":"b7522c89-1810-47e6-a103-b425286da3bc","encryption":"none","security":"auto"}]`
	body = `{
		"log": {"access": "/tmp/access.log"},
		"inbounds": [{"port": 10808, "listen": "0.0.0.0", "protocol": "socks"}],
		"api": {"tag": "api", "listen": "0.0.0.0:1"},
		"routing": {"rules": [{"domain": ["geosite:category-ru"], "outboundTag": "direct"}]},
		"outbounds": [
			{"protocol": "freedom", "tag": "direct"},
			{"protocol": "vless", "settings": {"vnext": [{"address": "10.0.0.1", "port": 443, "users": ` + users + `}]}},
			{"protocol": "vmess", "settings": {"vnext": [{"address": "10.0.0.1", "port": 443, "users": ` + users + `}]}},
			{"protocol": "trojan", "settings": {"servers": [{"address": "10.0.0.1", "port": 443, "password": "pw"}]}},
			{"protocol": "shadowsocks", "settings": {"servers": [{"address": "10.0.0.1", "port": 443, "method": "aes-256-gcm", "password": "pw"}]}},
			{"protocol": "socks", "settings": {"servers": [{"address": "10.0.0.1", "port": 1080, "users": [{"user": "u", "pass": "p"}]}]}}
		]
	}`

	out, err := serial.ParseSubscriptionURI(t.Context(), server.URL, &serial.ParseParams{})
	if err != nil {
		t.Fatalf("parse subscription: %v", err)
	}
	for _, banned := range []string{"inbounds", "vnext", "servers", "access.log", `"api"`, "routing"} {
		if strings.Contains(out, banned) {
			t.Errorf("%s survived in the config:\n%s", banned, out)
		}
	}
	if _, err := core.LoadConfig("json", bytes.NewReader([]byte(out))); err != nil {
		t.Errorf("xray rejected the config: %v", err)
	}

	// xray-core dials through the first outbound, a direct one would hide a dead vpn
	var conf struct{ Outbounds []struct{ Protocol string } }
	if err := json.Unmarshal([]byte(out), &conf); err != nil {
		t.Fatal(err)
	}
	if len(conf.Outbounds) != 6 || conf.Outbounds[0].Protocol != "vless" {
		t.Errorf("outbounds = %v, want all six with vless in front", conf.Outbounds)
	}

	for _, body = range []string{
		`[]`, `null`, `not json`, `{}`, `{"outbounds": [1]}`,
		`{"outbounds": [{"protocol": "freedom"}, {"protocol": "Blackhole"}]}`,
		`{"x": "` + strings.Repeat("a", 11<<20) + `", "outbounds": [{"protocol": "vless"}]}`,
	} {
		if _, err := serial.ParseSubscriptionURI(t.Context(), server.URL, &serial.ParseParams{}); err == nil {
			t.Errorf("body %.80s was accepted", body)
		}
	}

	status, body = http.StatusForbidden, `{}`
	if _, err := serial.ParseSubscriptionURI(t.Context(), server.URL, &serial.ParseParams{}); err == nil {
		t.Error("http 403 was accepted")
	}
}
