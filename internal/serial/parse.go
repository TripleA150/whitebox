package serial

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/quyxishi/whitebox/internal/serial/xray"
)

const (
	subscriptionFetchTimeout = 5 * time.Second
	subscriptionMaxBytes     = 10 << 20
)

type ParseParams struct {
	EnableDebug bool // {"loglevel":"debug","access":"none","error":""}
}

func (h *ParseParams) logConfig() *xray.LogConfig {
	if h.EnableDebug {
		return &xray.LogConfig{Loglevel: "debug", Access: "none", Error: ""}
	}
	return &xray.LogConfig{Loglevel: "none"}
}

// ParseURI converts a vpn share link into an xray-core config
func ParseURI(uri string, params *ParseParams) (out string, err error) {
	// the fragment is only a display name, which must not get a working link refused
	// over a stray percent sign
	uri, name, _ := strings.Cut(uri, "#")

	parsed, err := url.Parse(uri)
	if err != nil {
		// url.Error quotes the whole link, credentials included
		if uerr, ok := errors.AsType[*url.Error](err); ok {
			err = uerr.Err
		}

		slog.Error("unable to parse uri-based config as url.URL structure", "err", err)
		return "", err
	}

	parsed.Fragment = name
	if unescaped, err := url.PathUnescape(name); err == nil {
		parsed.Fragment = unescaped
	}

	xrayConfig := xray.XrayConfig{Log: params.logConfig()}

	out, err = xrayConfig.Parse(parsed)
	if err != nil {
		slog.Error("unable to parse uri-based config for xray-core", "err", err)
		return "", err
	}

	return out, nil
}

// ParseSubscriptionURI downloads a complete xray-core config and keeps nothing but its
// outbounds. The rest is third-party content that must not decide what a probe
// measures: a routing rule could send the target past the vpn, and whatever the config
// listens on would be opened on the whitebox host
func ParseSubscriptionURI(ctx context.Context, uri string, params *ParseParams) (out string, err error) {
	ctx, cancel := context.WithTimeout(ctx, subscriptionFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return "", fmt.Errorf("failed to construct json subscription request: %v", err)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to fetch json subscription uri: %v", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			slog.Error("failed to close response.body instance", "err", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("json subscription uri responded with %s", resp.Status)
	}

	decoder := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, subscriptionMaxBytes))
	decoder.UseNumber() // keep large integers intact

	var conf map[string]any
	if err := decoder.Decode(&conf); err != nil {
		return "", fmt.Errorf("json subscription is not a json object: %v", err)
	}
	if conf == nil {
		return "", errors.New("json subscription is null")
	}

	outbounds, err := tunnelFirst(conf["outbounds"])
	if err != nil {
		return "", err
	}

	var raw bytes.Buffer
	if err := json.NewEncoder(&raw).Encode(map[string]any{"log": params.logConfig(), "outbounds": outbounds}); err != nil {
		return "", fmt.Errorf("failed to serialize json subscription: %v", err)
	}

	return raw.String(), nil
}

// tunnelFirst moves the first vpn outbound to the front, which is where xray-core sends
// traffic without routing rules. Probing through one of localProtocols instead would
// report a dead vpn as alive
func tunnelFirst(list any) ([]any, error) {
	outbounds, _ := list.([]any)

	for i, v := range outbounds {
		outbound, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("json subscription outbound #%d is not an object", i)
		}
		flattenSettings(outbound)
	}

	i := slices.IndexFunc(outbounds, func(v any) bool {
		protocol, _ := v.(map[string]any)["protocol"].(string)
		return !slices.Contains(localProtocols, strings.ToLower(protocol))
	})
	if i < 0 {
		return nil, errors.New("json subscription has no vpn outbound")
	}

	return slices.Concat(outbounds[i:i+1], outbounds[:i], outbounds[i+1:]), nil
}

// localProtocols are the outbounds that do not lead to a vpn server
var localProtocols = []string{"", "freedom", "direct", "blackhole", "block", "dns", "loopback"}

// flattenSettings rewrites the nested vnext/servers form, which most panels still
// generate, into the flat one: xray-core v26.12 refuses to load the former
func flattenSettings(outbound map[string]any) {
	settings, ok := outbound["settings"].(map[string]any)
	if !ok {
		return
	}

	for _, key := range []string{"vnext", "servers"} {
		servers, ok := settings[key].([]any)
		if !ok || len(servers) == 0 {
			continue
		}
		server, ok := servers[0].(map[string]any)
		if !ok {
			continue
		}

		delete(settings, key)
		maps.Copy(settings, server)

		if users, ok := server["users"].([]any); ok && len(users) > 0 {
			if user, ok := users[0].(map[string]any); ok {
				delete(settings, "users")
				maps.Copy(settings, user)
			}
		}
	}
}
