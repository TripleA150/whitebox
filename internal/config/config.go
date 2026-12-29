package config

import (
	"cmp"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/goccy/go-yaml"
)

const (
	DefaultScopeName    string = "default"
	DefaultMaxRedirects int    = 5
)

type FailIfModule string

const (
	// Drop `Val` in that scenario
	FailIf_SSL FailIfModule = "ssl"

	FailIf_BodyMatchesRegexp  FailIfModule = "body_matches_regexp"
	FailIf_BodyJsonMatchesCEL FailIfModule = "body_json_matches_cel"

	// Expecting `name:value_regexp` as `Val`
	FailIf_HeaderMatchesRegexp FailIfModule = "header_matches_regexp"

	// Expecting a string of response status codes separated by comma as `Val` (e.g., "200,301-399,500")
	FailIf_StatusCodeMatches FailIfModule = "status_code_matches"
)

type WhiteboxConfig struct {
	Scopes map[string]ScopeRecord `yaml:"scopes,omitempty"`
	Xray   XrayRecord             `yaml:"xray,omitempty"`
}

func NewWhiteboxConfig() WhiteboxConfig {
	return WhiteboxConfig{
		Scopes: map[string]ScopeRecord{DefaultScopeName: NewScopeRecord()},
	}
}

// Load reads a YAML file from the given path and returns the parsed configuration
func Load(path string) (*WhiteboxConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		slog.Error("unable to read whitebox config file", "err", err)
		return nil, err
	}

	expandedData := ExpandEnvironment(data)

	var config WhiteboxConfig
	if err := yaml.UnmarshalWithOptions(expandedData, &config, yaml.Strict()); err != nil {
		slog.Error("unable to parse whitebox config file", "err", err)
		return nil, err
	}

	if config.Scopes == nil {
		config.Scopes = make(map[string]ScopeRecord)
	}

	for name, scope := range config.Scopes {
		if err := scope.Http.Validate(); err != nil {
			slog.Error("whitebox scope configuration is invalid", "name", name, "err", err)
			return nil, fmt.Errorf("invalid scope configuration: %v", err)
		}

		scope.Normalize()
		config.Scopes[name] = scope
	}

	if _, ok := config.Scopes[DefaultScopeName]; !ok {
		config.Scopes[DefaultScopeName] = NewScopeRecord()
	}

	if err := config.Xray.InstanceCache.Validate(); err != nil {
		slog.Error("whitebox xray.instance_cache configuration is invalid", "err", err)
		return nil, fmt.Errorf("invalid xray.instance_cache configuration: %v", err)
	}

	return &config, nil
}

type ScopeRecord struct {
	// Fallbacks to 5s by default
	Timeout time.Duration `yaml:"timeout,omitempty"`
	Http    HttpRecord    `yaml:"http,omitempty"`
}

func NewScopeRecord() ScopeRecord {
	return ScopeRecord{
		Timeout: 5 * time.Second,
		Http:    NewHttpRecord(),
	}
}

// Normalize applies defaults to fields the yaml omitted.
func (s *ScopeRecord) Normalize() {
	// a zero timeout would expire before the probe had a chance to start
	s.Timeout = cmp.Or(s.Timeout, 5*time.Second)

	if s.Http.MaxRedirects == nil {
		s.Http.MaxRedirects = new(DefaultMaxRedirects)
	}
}

type HttpRecord struct {
	// Fallbacks to 5 by default. Pointer so that an explicit 0, which means do not
	// follow redirects, is distinguishable from an absent key
	MaxRedirects *int `yaml:"max_redirects,omitempty"`

	// Fallbacks to GET by default
	Method   string            `yaml:"method,omitempty"`
	Headers  map[string]string `yaml:"headers,omitempty"`
	Body     string            `yaml:"body,omitempty"`
	BodyFile string            `yaml:"body_file,omitempty"`

	// Response validation constraints
	FailIf []FailIfRecord `yaml:"fail_if,omitempty"`
}

func NewHttpRecord() HttpRecord {
	return HttpRecord{
		MaxRedirects: new(DefaultMaxRedirects),
		Method:       "GET",
		Headers:      make(map[string]string),
	}
}

// Validate ensures the http configuration semantic correctness and compiles its rules
func (h *HttpRecord) Validate() error {
	for i := range h.FailIf {
		if err := h.FailIf[i].compile(); err != nil {
			return fmt.Errorf("http.fail_if[%d]: %w", i, err)
		}
	}
	return nil
}
