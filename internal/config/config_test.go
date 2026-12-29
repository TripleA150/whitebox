package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quyxishi/whitebox/internal/xraypool"
)

func load(t *testing.T, yaml string) (*WhiteboxConfig, error) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "whitebox.yml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestLoadDefaults(t *testing.T) {
	for name, yaml := range map[string]string{
		"empty file":     "",
		"only comments":  "# nothing here\n",
		"xray only":      "xray:\n  instance_cache:\n    enabled: true\n",
		"scope is empty": "scopes:\n  default:\n",
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := load(t, yaml)
			if err != nil {
				t.Fatalf("load: %v", err)
			}

			scope, ok := cfg.Scopes[DefaultScopeName]
			if !ok {
				t.Fatal("default scope is missing")
			}
			if scope.Timeout != 5*time.Second || *scope.Http.MaxRedirects != 5 {
				t.Errorf("timeout = %v, max_redirects = %d, want 5s and 5", scope.Timeout, *scope.Http.MaxRedirects)
			}
		})
	}
}

func TestLoadKeepsExplicitZeroRedirects(t *testing.T) {
	cfg, err := load(t, "scopes:\n  s:\n    http:\n      max_redirects: 0\n")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := *cfg.Scopes["s"].Http.MaxRedirects; got != 0 {
		t.Errorf("max_redirects = %d, want 0", got)
	}
}

func TestLoadRejectsMistakes(t *testing.T) {
	rule := func(mod, val string) string {
		return "scopes:\n  s:\n    http:\n      fail_if:\n        - mod: " + mod + "\n          val: '" + val + "'\n"
	}

	for name, yaml := range map[string]string{
		"misspelled key":      "scopes:\n  s:\n    timeuot: 5s\n",
		"unknown module":      rule("nope", "x"),
		"empty value":         rule("body_matches_regexp", ""),
		"body regexp":         rule("body_matches_regexp", "("),
		"header without name": rule("header_matches_regexp", "nginx"),
		"header regexp":       rule("header_matches_regexp", "Server:("),
		"status class":        rule("status_code_matches", "5xx"),
		"status range":        rule("status_code_matches", "399-300"),
		"cel syntax":          rule("body_json_matches_cel", "body.status =="),
		"cel unknown name":    rule("body_json_matches_cel", "response.status == 1"),
		"cel not a boolean":   rule("body_json_matches_cel", "1 + 1"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := load(t, yaml); err == nil {
				t.Error("config was accepted")
			}
		})
	}
}

// TestShippedExampleLoads keeps the annotated example honest
func TestShippedExampleLoads(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "whitebox.yml"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}

	for _, rule := range cfg.Scopes["check_alive"].Http.FailIf {
		if rule.Mod == FailIf_HeaderMatchesRegexp && (!rule.Regexp.MatchString("nginx") || !rule.Regexp.MatchString("Apache/2.4")) {
			t.Errorf("header rule %s does not match the servers it names", strings.TrimSpace(rule.Val))
		}
	}
}

func TestInstanceCacheOptions(t *testing.T) {
	cfg, err := load(t, "")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	want := xraypool.Options{Enabled: true, TTL: xraypool.DefaultTTL, MaxEntries: xraypool.DefaultMaxEntries}
	if got := cfg.Xray.InstanceCache.PoolOptions(); got != want {
		t.Errorf("defaults = %+v, want %+v", got, want)
	}

	cfg, err = load(t, "xray: {instance_cache: {enabled: false, ttl: 1m, max_entries: 3}}\n")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	want = xraypool.Options{Enabled: false, TTL: time.Minute, MaxEntries: 3}
	if got := cfg.Xray.InstanceCache.PoolOptions(); got != want {
		t.Errorf("explicit options = %+v, want %+v", got, want)
	}

	for _, option := range []string{"ttl: 10ms", "ttl: -1s", "max_entries: -1"} {
		if _, err := load(t, "xray: {instance_cache: {"+option+"}}\n"); err == nil {
			t.Errorf("%s was accepted", option)
		}
	}
}
