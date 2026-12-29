// Package awg dials through an AmneziaWG tunnel held entirely in userspace.
//
// xray-core only speaks plain wireguard, so amneziawg outbounds bypass it and use
// amneziawg-go with its own gVisor network stack.
package awg

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"

	"github.com/quyxishi/whitebox/internal/serial/xray/outbound/protocol"
)

// used for names in target urls when the config carries no DNS, same as xray-core
var defaultDNS = []string{"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"}

// Tunnel is a running AmneziaWG interface
type Tunnel struct {
	dev *device.Device
	net *netstack.Net

	mu       sync.Mutex
	endpoint string // host:port, empty once the peer has it
	peerKey  string // hex
}

// New brings the interface up. The server is not contacted before the first dial, so
// an unreachable or unresolvable one fails the probe rather than the setup
func New(conf protocol.AmneziaWGOutbound) (*Tunnel, error) {
	uapi, peerKey, err := uapiConfig(conf)
	if err != nil {
		return nil, err
	}

	var addresses []netip.Addr
	for _, v := range conf.Address {
		// wg-quick allows both 10.0.0.2 and 10.0.0.2/32
		ip, _, _ := strings.Cut(v, "/")
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return nil, fmt.Errorf("invalid interface address: %w", err)
		}
		addresses = append(addresses, addr)
	}
	if len(addresses) == 0 {
		return nil, errors.New("interface address is missing")
	}

	names := conf.RemoteDNS
	if len(names) == 0 {
		names = defaultDNS
	}

	var dns []netip.Addr
	for _, v := range names {
		addr, err := netip.ParseAddr(v)
		if err != nil {
			return nil, fmt.Errorf("invalid dns address: %w", err)
		}
		dns = append(dns, addr)
	}

	tun, tnet, err := netstack.CreateNetTUN(addresses, dns, conf.MTU)
	if err != nil {
		return nil, fmt.Errorf("unable to create network stack: %w", err)
	}

	// owns tun from here on, closing the device closes it as well
	dev := device.NewDevice(tun, conn.NewDefaultBind(), &device.Logger{
		Verbosef: func(format string, args ...any) { slog.Debug("awg: " + fmt.Sprintf(format, args...)) },
		Errorf:   func(format string, args ...any) { slog.Error("awg: " + fmt.Sprintf(format, args...)) },
	})

	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("invalid amneziawg settings: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("unable to bring interface up: %w", err)
	}

	return &Tunnel{dev: dev, net: tnet, endpoint: conf.Peers[0].Endpoint, peerKey: peerKey}, nil
}

// DialContext connects through the tunnel, resolving names inside of it
func (t *Tunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := t.setEndpoint(ctx); err != nil {
		return nil, fmt.Errorf("unable to resolve peer endpoint: %w", err)
	}

	return t.net.DialContext(ctx, network, addr)
}

func (t *Tunnel) setEndpoint(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.endpoint == "" {
		return nil
	}

	addr, err := resolve(ctx, t.endpoint)
	if err != nil {
		return err
	}
	if err := t.dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", t.peerKey, addr)); err != nil {
		return err
	}

	t.endpoint = ""
	return nil
}

func (t *Tunnel) Close() error {
	t.dev.Close()
	return nil
}

// uapiConfig renders the settings in the line protocol of amneziawg-go. Device keys
// have to precede the first public_key, which switches to configuring a peer
func uapiConfig(conf protocol.AmneziaWGOutbound) (uapi, peerKey string, err error) {
	if len(conf.Peers) != 1 {
		return "", "", fmt.Errorf("expected exactly one peer, got %d", len(conf.Peers))
	}
	peer := conf.Peers[0]

	var out strings.Builder

	secret, err := hexKey(conf.SecretKey)
	if err != nil {
		return "", "", fmt.Errorf("invalid private key: %w", err)
	}
	fmt.Fprintf(&out, "private_key=%s\n", secret)

	for _, param := range slices.Sorted(maps.Keys(conf.Params)) {
		value := conf.Params[param]
		if strings.ContainsAny(param+value, "\r\n") {
			return "", "", fmt.Errorf("parameter %q contains a line break", param)
		}
		if param == "header_protection_key" {
			if value, err = hexKey(value); err != nil {
				return "", "", fmt.Errorf("invalid header protection key: %w", err)
			}
		}
		fmt.Fprintf(&out, "%s=%s\n", param, value)
	}

	public, err := hexKey(peer.PublicKey)
	if err != nil {
		return "", "", fmt.Errorf("invalid peer public key: %w", err)
	}
	fmt.Fprintf(&out, "public_key=%s\n", public)

	if peer.PreSharedKey != "" {
		preshared, err := hexKey(peer.PreSharedKey)
		if err != nil {
			return "", "", fmt.Errorf("invalid peer preshared key: %w", err)
		}
		fmt.Fprintf(&out, "preshared_key=%s\n", preshared)
	}

	if _, _, err := net.SplitHostPort(peer.Endpoint); err != nil {
		return "", "", fmt.Errorf("invalid peer endpoint: %w", err)
	}

	out.WriteString("allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n")

	return out.String(), public, nil
}

func hexKey(key string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("expected 32 bytes, got %d", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

// resolve turns host:port into ip:port, the only form amneziawg-go accepts
func resolve(ctx context.Context, endpoint string) (netip.AddrPort, error) {
	host, service, err := net.SplitHostPort(endpoint)
	if err != nil {
		return netip.AddrPort{}, err
	}

	port, err := net.DefaultResolver.LookupPort(ctx, "udp", service)
	if err != nil {
		return netip.AddrPort{}, err
	}

	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.AddrPort{}, err
	}

	return netip.AddrPortFrom(ips[0].Unmap(), uint16(port)), nil
}
