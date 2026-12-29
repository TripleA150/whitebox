package probe

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	neturl "net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/gin-gonic/gin"

	"github.com/quyxishi/whitebox/internal/config"
	"github.com/quyxishi/whitebox/internal/xraypool"
)

// newProbeRouter serves /probe with a "test" scope made of the given yaml lines
func newProbeRouter(t *testing.T, scope string) *gin.Engine {
	t.Helper()

	path := filepath.Join(t.TempDir(), "whitebox.yml")
	if err := os.WriteFile(path, []byte("scopes:\n  test:\n"+scope), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	pool := NewInstancePool(xraypool.Options{Enabled: true})
	t.Cleanup(func() { _ = pool.Close() })

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/probe", NewProbeHandler(config.NewConfigWrapper(cfg), pool).Probe)
	return router
}

func runProbe(t *testing.T, router *gin.Engine, uri, target string, header http.Header) string {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/probe?"+neturl.Values{
		"ctx": {uri}, "target": {target}, "scope": {"test"},
	}.Encode(), nil)
	req.Header = header

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("probe status = %d, body: %s", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

func wantMetric(t *testing.T, body, line string) {
	t.Helper()
	if !strings.Contains(body, "\n"+line+"\n") {
		t.Errorf("want %q, got:\n%s", line, body)
	}
}

func TestProbeOverVless(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e: stands up a real vless tunnel")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/truncated", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/headers", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "host=%s ua=%q", r.Host, r.Header.Values("User-Agent"))
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/headers", http.StatusFound)
	})
	mux.HandleFunc("/huge", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, maxBodyBytes+1))
	})
	mux.HandleFunc("/slow", func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	})
	target := httptest.NewServer(mux)
	t.Cleanup(target.Close)

	port := freePort(t)
	startVlessServer(t, port)
	uri := fmt.Sprintf("vless://%s@127.0.0.1:%d?type=tcp&security=none", e2eClientUUID, port)

	t.Run("truncated body fails despite a matching rule", func(t *testing.T) {
		router := newProbeRouter(t, "    http: {fail_if: [{mod: body_matches_regexp, val: ok, inv: true}]}\n")
		wantMetric(t, runProbe(t, router, uri, target.URL+"/truncated", nil), "tun_probe_success 0")
	})

	t.Run("oversized body fails only where it has to be kept", func(t *testing.T) {
		router := newProbeRouter(t, "    http: {fail_if: [{mod: body_matches_regexp, val: absent}]}\n")
		wantMetric(t, runProbe(t, router, uri, target.URL+"/huge", nil), "tun_probe_success 0")

		router = newProbeRouter(t, "    timeout: 5s\n")
		wantMetric(t, runProbe(t, router, uri, target.URL+"/huge", nil), "tun_probe_success 1")
	})

	t.Run("host and lowercase user-agent are applied once", func(t *testing.T) {
		router := newProbeRouter(t, `    http:
      headers: {host: example.com, user-agent: custom}
      fail_if: [{mod: body_matches_regexp, val: 'host=example.com ua=\["custom"\]', inv: true}]
`)
		wantMetric(t, runProbe(t, router, uri, target.URL+"/headers", nil), "tun_probe_success 1")
	})

	t.Run("redirects are followed by default", func(t *testing.T) {
		router := newProbeRouter(t, "    timeout: 5s\n")
		wantMetric(t, runProbe(t, router, uri, target.URL+"/redirect", nil), "tun_probe_success 1")
	})

	t.Run("scrape timeout wins over the scope one", func(t *testing.T) {
		router := newProbeRouter(t, "    timeout: 8s\n")

		start := time.Now()
		body := runProbe(t, router, uri, target.URL+"/slow", http.Header{"X-Prometheus-Scrape-Timeout-Seconds": {"1.5"}})

		if elapsed := time.Since(start); elapsed > 4*time.Second {
			t.Errorf("probe took %v, prometheus would have given up after 1.5s", elapsed)
		}
		wantMetric(t, body, "tun_probe_success 0")
		if strings.Contains(body, "\ntun_probe_duration_seconds 0\n") {
			t.Error("failed probe reports no duration")
		}
	})
}

const awgObfuscation = `Jc = 3
Jmin = 50
Jmax = 200
S1 = 20
S2 = 78
H1 = 39131278
H2 = 832138185
H3 = 1436957857
H4 = 1635877746
`

// startAwgServer brings up an AmneziaWG peer with an http server on 10.9.0.1:80 and
// returns the ini config of its client
func startAwgServer(t *testing.T) string {
	t.Helper()

	newKey := func() *ecdh.PrivateKey {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	server, client := newKey(), newKey()
	psk := newKey().Bytes()

	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil, 1420)
	if err != nil {
		t.Fatalf("create server netstack: %v", err)
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)

	port := freePort(t)
	uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\n", hex.EncodeToString(server.Bytes()), port) +
		strings.ToLower(strings.ReplaceAll(awgObfuscation, " ", "")) +
		fmt.Sprintf("public_key=%s\npreshared_key=%s\nallowed_ip=10.9.0.2/32\n",
			hex.EncodeToString(client.PublicKey().Bytes()), hex.EncodeToString(psk))
	if err := dev.IpcSet(uapi); err != nil {
		t.Fatalf("configure server: %v", err)
	}
	if err := dev.Up(); err != nil {
		t.Fatalf("start server: %v", err)
	}

	listener, err := tnet.ListenTCPAddrPort(netip.MustParseAddrPort("10.9.0.1:80"))
	if err != nil {
		t.Fatalf("listen inside the tunnel: %v", err)
	}
	web := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintln(w, "ok")
	})}
	go func() { _ = web.Serve(listener) }()
	t.Cleanup(func() { _ = web.Close() })

	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\n%s\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = localhost:%d\n",
		b64(client.Bytes()), awgObfuscation, b64(server.PublicKey().Bytes()), b64(psk), port)
}

func TestProbeOverAmneziaWG(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e: stands up a real amneziawg tunnel")
	}

	ini := startAwgServer(t)
	router := newProbeRouter(t, "    timeout: 3s\n")

	probe := func(t *testing.T, ini string) string {
		uri := "awg://" + base64.StdEncoding.EncodeToString([]byte(ini))
		return runProbe(t, router, uri, "http://10.9.0.1/", nil)
	}

	t.Run("matching parameters", func(t *testing.T) {
		body := probe(t, ini)
		wantMetric(t, body, "tun_probe_success 1")
		wantMetric(t, body, "tun_probe_http_status_code 200")
	})

	// the server only answers obfuscated packets, so this proves the parameters
	// reach the wire
	t.Run("plain wireguard is not answered", func(t *testing.T) {
		wantMetric(t, probe(t, strings.Replace(ini, awgObfuscation, "", 1)), "tun_probe_success 0")
	})

	t.Run("unresolvable endpoint is a failed probe", func(t *testing.T) {
		wantMetric(t, probe(t, strings.Replace(ini, "localhost:", "nonexistent.invalid:", 1)), "tun_probe_success 0")
	})
}

func TestFailedRule(t *testing.T) {
	const body = `{"status":"ok"}`

	tests := []struct {
		mod, val string
		matches  bool
	}{
		{"ssl", "", true},
		{"status_code_matches", "200", false},
		{"status_code_matches", "301, 500-503", true},
		{"body_matches_regexp", "status", true},
		{"body_matches_regexp", "absent", false},
		{"header_matches_regexp", "Server:nginx", true},
		{"header_matches_regexp", "Server:apache", false},
		{"header_matches_regexp", "X-Absent:.*", false},
		{"body_json_matches_cel", `body.status == "ok"`, true},
		{"body_json_matches_cel", `body.status == "down"`, false},
	}

	resp := &http.Response{StatusCode: 502, TLS: &tls.ConnectionState{}, Header: http.Header{"Server": {"nginx"}}}

	for _, tt := range tests {
		for _, inv := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s %s inv=%v", tt.mod, tt.val, inv), func(t *testing.T) {
				http := config.HttpRecord{FailIf: []config.FailIfRecord{{Mod: config.FailIfModule(tt.mod), Val: tt.val, Inv: inv}}}
				if err := http.Validate(); err != nil {
					t.Fatal(err)
				}

				want := config.FailIfModule("")
				if tt.matches != inv {
					want = config.FailIfModule(tt.mod)
				}
				if got := failedRule(t.Context(), http.FailIf, resp, []byte(body)); got != want {
					t.Errorf("failedRule = %q, want %q", got, want)
				}

				// an expression that cannot be evaluated fails whether inverted or not
				if tt.mod == "body_json_matches_cel" {
					if got := failedRule(t.Context(), http.FailIf, resp, []byte("not json")); got == "" {
						t.Error("rule passed on a body that is not json")
					}
				}
			})
		}
	}
}

// TestProbeOverMkcp talks to a server that applies the masks one by one, the way the
// kcp transport put header and seed on the wire before they became masks
func TestProbeOverMkcp(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e: stands up a real vless tunnel")
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintln(w, "ok")
	}))
	t.Cleanup(target.Close)

	port := freePort(t)
	startVlessServerOver(t, port, `{"network": "kcp", "finalmask": {"udp": [
		{"type": "mkcp-legacy", "settings": {"value": "seed"}},
		{"type": "mkcp-legacy", "settings": {"header": "dtls"}}
	]}}`)

	uri := fmt.Sprintf("vless://%s@127.0.0.1:%d?type=kcp&security=none&headerType=dtls&seed=seed", e2eClientUUID, port)
	wantMetric(t, runProbe(t, newProbeRouter(t, "    timeout: 5s\n"), uri, target.URL, nil), "tun_probe_success 1")
}

// TestProbeOverSubscriptionIgnoresRouting asserts a rule that sends the target past the
// vpn does not make a dead vpn look alive
func TestProbeOverSubscriptionIgnoresRouting(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintln(w, "ok")
	}))
	t.Cleanup(target.Close)

	subscription := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{
			"routing": {"rules": [{"ip": ["127.0.0.0/8"], "outboundTag": "direct"}]},
			"outbounds": [
				{"tag": "direct", "protocol": "freedom"},
				{"tag": "proxy", "protocol": "vless", "settings": {"address": "127.0.0.1", "port": %d, "id": %q, "encryption": "none"}}
			]
		}`, freePort(t), e2eClientUUID)
	}))
	t.Cleanup(subscription.Close)

	router := newProbeRouter(t, "    timeout: 2s\n")
	wantMetric(t, runProbe(t, router, subscription.URL, target.URL, nil), "tun_probe_success 0")
}
