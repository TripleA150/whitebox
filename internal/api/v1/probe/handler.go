package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptrace"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/cel-go/cel"
	"github.com/quyxishi/whitebox"
	"github.com/quyxishi/whitebox/internal/config"
	mlog "github.com/quyxishi/whitebox/internal/log"
	"github.com/quyxishi/whitebox/internal/serial"
	"golang.org/x/net/publicsuffix"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/wireguard"
)

func matchCELExpression(ctx context.Context, body []byte, program cel.Program) (bool, error) {
	var bodyJSON any
	if err := json.Unmarshal(body, &bodyJSON); err != nil {
		return false, fmt.Errorf("failed to unmarshall http body to json due: %v", err)
	}

	result, _, err := program.ContextEval(ctx, map[string]any{"body": bodyJSON})
	if err != nil {
		return false, fmt.Errorf("failed to evaluate CEL due: %v", err)
	}

	matched, ok := result.Value().(bool)
	if !ok {
		return false, fmt.Errorf("CEL evaluation result is not a boolean, but %s", result.Type().TypeName())
	}

	return matched, nil
}

func matchHeader(headers http.Header, rule *config.FailIfRecord) bool {
	// currently, blindly treating missing header as not matched
	values := headers.Values(rule.Header)

	return len(values) > 0 && !slices.ContainsFunc(values, func(v string) bool {
		return !rule.Regexp.MatchString(v)
	})
}

func matchStatusCode(actual int, ranges []config.StatusRange) bool {
	return slices.ContainsFunc(ranges, func(r config.StatusRange) bool {
		return actual >= r.Min && actual <= r.Max
	})
}

// failedRule returns the module of the first rule that fails the response, or an empty
// one when every rule is satisfied
func failedRule(ctx context.Context, rules []config.FailIfRecord, resp *http.Response, body []byte) config.FailIfModule {
	for i := range rules {
		rule := &rules[i]

		var matched bool
		switch rule.Mod {
		case config.FailIf_SSL:
			matched = resp.TLS != nil
		case config.FailIf_BodyMatchesRegexp:
			matched = rule.Regexp.Match(body)
		case config.FailIf_BodyJsonMatchesCEL:
			var err error
			matched, err = matchCELExpression(ctx, body, rule.Program)
			if err != nil {
				slog.Warn("http.fail_if: unable to perform CEL validation", "idx", i, "err", err)
				return rule.Mod // whether inverted or not
			}
		case config.FailIf_HeaderMatchesRegexp:
			matched = matchHeader(resp.Header, rule)
		case config.FailIf_StatusCodeMatches:
			matched = matchStatusCode(resp.StatusCode, rule.Codes)
		}
		slog.Debug("http.fail_if: trace", "idx", i, "mod", rule.Mod, "matched", matched, "inv", rule.Inv)

		if matched != rule.Inv {
			return rule.Mod
		}
	}

	return ""
}

// maxBodyBytes caps what fail_if rules hold in memory
const maxBodyBytes = 10 << 20

// scrapeTimeoutOffset is left for the response to travel back to prometheus
const scrapeTimeoutOffset = 500 * time.Millisecond

// scrapeBudget returns how long prometheus is going to wait for this probe, or zero
// when the request did not come from prometheus. A probe that outlives the scrape is
// dropped as a whole, so the failure it was about to report would never be recorded
func scrapeBudget(header http.Header) time.Duration {
	seconds, err := strconv.ParseFloat(header.Get("X-Prometheus-Scrape-Timeout-Seconds"), 64)
	if err != nil {
		return 0
	}

	return max(0, time.Duration(seconds*float64(time.Second))-scrapeTimeoutOffset)
}

// setHeaders applies the configured headers, keeping the spelling of their names
func setHeaders(req *http.Request, headers map[string]string) {
	for k, v := range headers {
		canonical := http.CanonicalHeaderKey(k)

		if canonical == "Host" {
			// net/http ignores a Host entry in Header
			req.Host = v
		} else if _, found := req.Header[canonical]; found {
			// overrides a default instead of being sent next to it
			req.Header[canonical] = []string{v}
		} else {
			req.Header[k] = []string{v}
		}
	}
}

type ProbeHandler struct {
	configWrapper *config.WhiteboxConfigWrapper
	pool          *InstancePool
}

func NewProbeHandler(wrapper *config.WhiteboxConfigWrapper, pool *InstancePool) *ProbeHandler {
	return &ProbeHandler{
		configWrapper: wrapper,
		pool:          pool,
	}
}

type ProbeParams struct {
	Connection string
	Scheme     string
	Target     string
	Scope      string
}

func (h *ProbeHandler) parseProbeParams(ctx *gin.Context, cfg *config.WhiteboxConfig) (out ProbeParams, ok bool) {
	out.Connection, ok = ctx.GetQuery("ctx")
	if !ok {
		ctx.String(http.StatusBadRequest, "VPN connection query-param 'ctx' is missing")
		return
	}

	scheme, _, found := strings.Cut(out.Connection, "://")
	if !found {
		scheme = "<empty>"
	}
	out.Scheme = strings.ToLower(scheme)

	target, ok := ctx.GetQuery("target")
	if !ok {
		ctx.String(http.StatusBadRequest, "Target query-param is missing")
		return
	}
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = "http://" + target
	}

	out.Target = target

	out.Scope = ctx.DefaultQuery("scope", config.DefaultScopeName)
	if _, ok = cfg.Scopes[out.Scope]; !ok {
		ctx.String(http.StatusBadRequest, fmt.Sprintf("Scope '%s' does not exists in configuration", out.Scope))
		return
	}

	return out, true
}

// buildXrayConf generates the xray-core config json for this probe.
//
// It stops short of core.LoadConfig so the json itself can key the instance
// cache; loading it into protobufs is deferred to a cache miss
func (h *ProbeHandler) buildXrayConf(probeCtx context.Context, ctx *gin.Context, params *ProbeParams) (conf string, ok bool) {
	parseParams := &serial.ParseParams{EnableDebug: mlog.Enabled(slog.LevelDebug)}

	var err error
	switch params.Scheme {
	case "http", "https":
		slog.Debug("assuming that ctx is json subscription link")
		conf, err = serial.ParseSubscriptionURI(probeCtx, params.Connection, parseParams)
	default:
		slog.Debug("assuming that ctx is direct vpn connection uri")
		conf, err = serial.ParseURI(params.Connection, parseParams)
	}

	if err != nil {
		ctx.String(http.StatusBadRequest, "Unable to parse uri-based config for xray-core due: %v", err)
		return "", false
	}

	return conf, true
}

func (h *ProbeHandler) Probe(ctx *gin.Context) {
	// todo!
	//  - duration phase=tunnel metrics
	//  - sublinks support [raw, json]
	//  - metrics for sublinks
	//  - H3/QUIC support

	cfg := h.configWrapper.Get()
	params, ok := h.parseProbeParams(ctx, cfg)
	if !ok {
		return
	}

	scope := cfg.Scopes[params.Scope]

	// derive from the gin request so a client-side scrape timeout actually
	// aborts the probe: http.Server.WriteTimeout does not stop the handler
	// goroutine, and a probe that never returns holds its instance lease open
	probeCtx := ctx.Request.Context()
	if budget := scrapeBudget(ctx.Request.Header); budget > 0 {
		var cancel context.CancelFunc
		probeCtx, cancel = context.WithTimeout(probeCtx, budget)
		defer cancel()
	}

	xrayConf, ok := h.buildXrayConf(probeCtx, ctx, &params)
	if !ok {
		return
	}

	slog.Info(
		"recv probe w/",
		"scheme", params.Scheme,
		"target", params.Target,
		"scope", params.Scope,
		"timeout", scope.Timeout,
		"http.method", scope.Http.Method,
		"http.maxRedirects", *scope.Http.MaxRedirects,
	)

	// *

	probeSuccessGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "tun_probe_success",
		Help: "Displays whether or not the probe over tunnel was a success",
	})

	probeDurationGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "tun_probe_duration_seconds",
		Help: "Returns how long the probe took to complete in seconds",
	})

	probeDurationGaugeVec := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "tun_probe_http_duration_seconds",
		Help: "Duration of HTTP request by phase, summed over all traces",
	}, []string{"phase"})

	probeContentLengthGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "tun_probe_http_content_length_bytes",
		Help: "Length of HTTP content response in bytes",
	})

	probeBodyUncompressedLengthGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "tun_probe_http_uncompressed_body_length_bytes",
		Help: "Length of uncompressed response body in bytes",
	})

	probeRedirectsGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "tun_probe_http_redirects",
		Help: "The number of redirects",
	})

	probeIsSslGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "tun_probe_http_ssl",
		Help: "Indicates if SSL was used for the final trace",
	})

	probeHttpStatusCodeGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "tun_probe_http_status_code",
		Help: "Response HTTP status code",
	})

	// a probe over a reused instance has a structurally different connect phase
	// from a cold one, so the duration series is only interpretable alongside it
	probeInstanceCachedGauge := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "tun_probe_instance_cached",
		Help: "Indicates if the probe reused an already-built xray instance",
	})

	for _, lv := range []string{"resolve", "connect", "tls", "processing", "transfer"} {
		probeDurationGaugeVec.WithLabelValues(lv)
	}

	probeFailedDueToSSL := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "tun_probe_failed_due_to_ssl",
		Help: "Indicates if probe failed due to ssl",
	})

	probeFailedDueToRegexBody := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "tun_probe_failed_due_to_regex_body",
		Help: "Indicates if probe failed due to regex on body",
	})

	probeFailedDueToRegexHeader := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "tun_probe_failed_due_to_regex_header",
		Help: "Indicates if probe failed due to regex on header",
	})

	probeFailedDueToCEL := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "tun_probe_failed_due_to_cel",
		Help: "Indicates if probe failed due to CEL expression",
	})

	probeFailedDueToStatusCode := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "tun_probe_failed_due_to_status",
		Help: "Indicates if probe failed due to status code",
	})

	failIfMetrics := map[config.FailIfModule]prometheus.Gauge{
		config.FailIf_SSL:                 probeFailedDueToSSL,
		config.FailIf_BodyMatchesRegexp:   probeFailedDueToRegexBody,
		config.FailIf_HeaderMatchesRegexp: probeFailedDueToRegexHeader,
		config.FailIf_BodyJsonMatchesCEL:  probeFailedDueToCEL,
		config.FailIf_StatusCodeMatches:   probeFailedDueToStatusCode,
	}

	registry := prometheus.NewRegistry()
	registry.MustRegister(probeSuccessGauge)
	registry.MustRegister(probeDurationGauge)
	registry.MustRegister(probeDurationGaugeVec)
	registry.MustRegister(probeContentLengthGauge)
	registry.MustRegister(probeBodyUncompressedLengthGauge)
	registry.MustRegister(probeRedirectsGauge)
	registry.MustRegister(probeIsSslGauge)
	registry.MustRegister(probeInstanceCachedGauge)

	// *

	failIfBody := false
	for _, v := range scope.Http.FailIf {
		if !failIfBody && strings.HasPrefix(string(v.Mod), "body") {
			failIfBody = true
		}

		if metric, exists := failIfMetrics[v.Mod]; exists {
			registry.MustRegister(metric)
		}
	}

	// *

	lease, err := h.acquireInstance(probeCtx, xrayConf)
	if err != nil {
		switch {
		case errors.Is(err, ErrLoadConfig):
			slog.Error("failed to load xray config", "err", err)
			ctx.String(http.StatusInternalServerError, "Unable to load xray config: %s", err.Error())
		case errors.Is(err, ErrNewInstance):
			slog.Error("failed to init xray instance", "err", err)
			ctx.String(http.StatusInternalServerError, "Unable to init xray instance: %s", err.Error())
		default:
			slog.Error("failed to start xray instance", "err", err)
			ctx.String(http.StatusInternalServerError, "Unable to start xray instance: %s", err.Error())
		}
		return
	}
	// registered before the transport's own cleanup so that, unwinding LIFO, no
	// idle connection can outlive the instance it was dialed through
	defer lease.Release()

	instance := lease.Value()
	probeInstanceCachedGauge.Set(float64(Bool2int(lease.Cached())))

	// *

	redirectCounter := RedirectCounter{Max: *scope.Http.MaxRedirects}

	transport := &http.Transport{
		DialContext:  instance.DialContext,
		MaxIdleConns: 4,
		// a backstop only; CloseIdleConnections below is the real reaper. left
		// at its zero value, idle connections over the tunnel are never reaped
		IdleConnTimeout: 10 * time.Second,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport:     transport,
		CheckRedirect: redirectCounter.CheckRedirect,
	}

	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		slog.Error("failed to make cookiejar.Jar", "err", err)
		ctx.String(http.StatusInternalServerError, "Unable to make cookiejar.Jar due: %v", err)
		return
	}
	client.Jar = jar

	// inject custom transport that tracks traces for each redirect
	tt := RoundTransport{Transport: client.Transport}
	client.Transport = &tt

	trace := &httptrace.ClientTrace{
		GetConn:              tt.GetConn,
		DNSStart:             tt.DNSStart,
		DNSDone:              tt.DNSDone,
		TLSHandshakeStart:    tt.TLSHandshakeStart,
		TLSHandshakeDone:     tt.TLSHandshakeDone,
		ConnectStart:         tt.ConnectStart,
		ConnectDone:          tt.ConnectDone,
		GotConn:              tt.GotConn,
		GotFirstResponseByte: tt.GotFirstResponseByte,
	}

	var body io.Reader

	if scope.Http.BodyFile != "" {
		fileData, err := os.ReadFile(scope.Http.BodyFile)
		if err != nil {
			slog.Error("failed to read body file", "path", scope.Http.BodyFile, "err", err)
			ctx.String(http.StatusInternalServerError, "Unable to read body file due: %v", err)
			return
		}

		body = bytes.NewReader(fileData)
	} else if scope.Http.Body != "" {
		body = strings.NewReader(scope.Http.Body)
	} else {
		body = bytes.NewBuffer([]byte{})
	}

	req, err := http.NewRequest(scope.Http.Method, params.Target, body)
	if err != nil {
		slog.Error("failed to to construct http.Request", "err", err)
		ctx.String(http.StatusInternalServerError, "Unable to construct http.Request due: %v", err)
		return
	}

	req.Header.Set("user-agent", fmt.Sprintf("whitebox/%s", whitebox.Version()))
	req.Header.Set("accept", "*/*")

	setHeaders(req, scope.Http.Headers)

	// the server-wide write timeout is shorter than some scopes are allowed to take
	deadline := time.Now().Add(scope.Timeout + 10*time.Second)
	if err := http.NewResponseController(ctx.Writer).SetWriteDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		slog.Warn("failed to extend response write deadline", "err", err)
	}

	reqCtx, cancel := context.WithTimeout(probeCtx, scope.Timeout)
	defer cancel()

	req = req.WithContext(httptrace.WithClientTrace(reqCtx, trace))

	// *

	var probeSuccess float64 = 1
	var probeBodyBytes float64

	probeStart := time.Now()

	resp, err := client.Do(req)
	if err != nil {
		probeSuccess = 0
		slog.Error("probe failed", "err", err)
	}
	if resp != nil {
		defer func() {
			if err := resp.Body.Close(); err != nil {
				slog.Error("failed to close response.Body instance", "err", err)
			}
		}()

		byteCounter := &ByteCounter{ReadCloser: resp.Body}

		var body []byte
		if failIfBody {
			body, err = io.ReadAll(http.MaxBytesReader(nil, byteCounter, maxBodyBytes))
			if err != nil {
				slog.Error("failed to read http response body for validation", "err", err)
				probeSuccess = 0
			}
		}

		// a body that did not arrive in full is nothing to validate
		if probeSuccess == 1 {
			if failed := failedRule(reqCtx, scope.Http.FailIf, resp, body); failed != "" {
				probeSuccess = 0
				failIfMetrics[failed].Set(1)
			}
		}

		if !failIfBody {
			// drain manually if we haven't already read it for validation
			_, err = io.Copy(io.Discard, byteCounter)
			if err != nil {
				slog.Error("failed to discard http response body", "err", err)
				probeSuccess = 0
			}
		}

		tt.Finish()

		probeBodyBytes = float64(byteCounter.n)

		if err := byteCounter.Close(); err != nil {
			slog.Error("failed to close byteCounter instance", "err", err)
		}

		registry.MustRegister(probeHttpStatusCodeGauge)
		probeHttpStatusCodeGauge.Set(float64(resp.StatusCode))
		probeContentLengthGauge.Set(float64(resp.ContentLength))

		if resp.TLS != nil {
			probeIsSslGauge.Set(float64(1))
		}

		slog.Info(
			"probe finished",
			"success", probeSuccess,
			"scheme", params.Scheme,
			"target", resp.Request.URL,
			"scope", params.Scope,
			"timeout", scope.Timeout,
			"http.method", resp.Request.Method,
			"http.redirects", redirectCounter.Total,
			"http.status", resp.Status,
			"http.contentLength", resp.ContentLength,
			"http.bodyLength", byteCounter.n,
		)
	}

	// *

	// wall clock rather than trace timestamps: the dns/connect hooks only
	// fire for transports whose dial chain reaches a net.Dialer, so a
	// trace-derived total is 9.2e9 on hysteria2 and wireguard
	probeDurationGauge.Set(time.Since(probeStart).Seconds())
	probeSuccessGauge.Set(probeSuccess)
	probeBodyUncompressedLengthGauge.Set(probeBodyBytes)
	probeRedirectsGauge.Set(float64(redirectCounter.Total))

	tt.mu.Lock()
	defer tt.mu.Unlock()

	observeTraces(probeDurationGaugeVec, tt.Traces)

	// *

	promHandler := promhttp.HandlerFor(registry, promhttp.HandlerOpts{})
	promHandler.ServeHTTP(ctx.Writer, ctx.Request)
}
