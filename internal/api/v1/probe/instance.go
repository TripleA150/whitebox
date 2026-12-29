package probe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"

	"github.com/quyxishi/whitebox/internal/awg"
	"github.com/quyxishi/whitebox/internal/serial/xray/outbound/protocol"
	"github.com/quyxishi/whitebox/internal/xraypool"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

var (
	ErrLoadConfig    = errors.New("unable to load xray config")
	ErrNewInstance   = errors.New("unable to init xray instance")
	ErrStartInstance = errors.New("unable to start xray instance")
)

// Tunnel is a started vpn connection that probes dial through
type Tunnel interface {
	io.Closer
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

type xrayTunnel struct{ *core.Instance }

func (t xrayTunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dest, err := xnet.ParseDestination(network + ":" + addr)
	if err != nil {
		return nil, err
	}

	return core.Dial(ctx, t.Instance, dest)
}

// InstancePool caches started tunnels across probes
type InstancePool = xraypool.Pool[Tunnel]

// NewInstancePool builds the pool that ProbeHandler leases instances from
func NewInstancePool(opts xraypool.Options) *InstancePool {
	return xraypool.New[Tunnel](opts)
}

// instanceKey identifies a generated xray config.
//
// The config json is hashed rather than kept verbatim because it carries client
// uuids and wireguard private keys, and the key reaches debug logs
func instanceKey(conf string) string {
	sum := sha256.Sum256([]byte(conf))
	return hex.EncodeToString(sum[:])
}

// newTunnel starts whatever the generated config describes
func newTunnel(conf string) (Tunnel, error) {
	var parsed struct {
		Outbounds []struct {
			Protocol string          `json:"protocol"`
			Settings json.RawMessage `json:"settings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(conf), &parsed); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLoadConfig, err)
	}

	// xray dials through its first outbound, so that is the one that decides
	if len(parsed.Outbounds) > 0 && parsed.Outbounds[0].Protocol == protocol.ProtocolAmneziaWG {
		var settings protocol.AmneziaWGOutbound
		if err := json.Unmarshal(parsed.Outbounds[0].Settings, &settings); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrLoadConfig, err)
		}

		tunnel, err := awg.New(settings)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrNewInstance, err)
		}
		return tunnel, nil
	}

	instance, err := newXrayInstance(conf)
	if err != nil {
		return nil, err
	}
	return xrayTunnel{instance}, nil
}

// newXrayInstance loads, constructs and starts an instance, closing whatever was
// already built if any step fails.
//
// The close-on-failed-start is not incidental: for wireguard outbounds the gVisor
// netstack is stood up inside core.New, so returning from a failed Start without
// closing orphans a whole netstack
func newXrayInstance(conf string) (*core.Instance, error) {
	xrayConf, err := core.LoadConfig("json", strings.NewReader(conf))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLoadConfig, err)
	}

	instance, err := core.New(xrayConf)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNewInstance, err)
	}

	if err := instance.Start(); err != nil {
		if cerr := instance.Close(); cerr != nil {
			slog.Error("failed to close xray instance after failed start", "err", cerr)
		}
		return nil, fmt.Errorf("%w: %v", ErrStartInstance, err)
	}

	return instance, nil
}

// wireguardProtocols are the outbound protocol names that stand up a wireguard
// tunnel. amneziawg is what the awg scheme is serialized as; the other spelling is
// listed because a json subscription writes the protocol name itself
var wireguardProtocols = map[string]struct{}{
	"wireguard": {},
	"amneziawg": {},
	"awg":       {},
}

func poolable(conf string) bool {
	var parsed struct {
		Outbounds []struct {
			Protocol string `json:"protocol"`
		} `json:"outbounds"`
	}

	if err := json.Unmarshal([]byte(conf), &parsed); err != nil {
		// unreadable json is about to fail in core.LoadConfig anyway, and there
		// is nothing worth caching behind it
		return false
	}

	for _, out := range parsed.Outbounds {
		if _, found := wireguardProtocols[strings.ToLower(strings.TrimSpace(out.Protocol))]; found {
			return false
		}
	}

	return true
}

// acquireInstance leases a started tunnel for the given generated config
func (h *ProbeHandler) acquireInstance(ctx context.Context, conf string) (*xraypool.Lease[Tunnel], error) {
	build := func(context.Context) (Tunnel, error) {
		return newTunnel(conf)
	}

	if !poolable(conf) {
		return h.pool.AcquireUncached(ctx, build)
	}

	return h.pool.Acquire(ctx, instanceKey(conf), build)
}
