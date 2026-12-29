package config

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/cel-go/cel"
)

type FailIfRecord struct {
	// Predicate, see FailIf_* constants modules
	Mod FailIfModule `yaml:"mod,omitempty"`

	// Value
	Val string `yaml:"val,omitempty"`

	// Invert predicate
	Inv bool `yaml:"inv,omitempty"`

	// Compiled form of Val, filled in by compile. Only the ones Mod needs are set
	Header  string         `yaml:"-"`
	Regexp  *regexp.Regexp `yaml:"-"`
	Program cel.Program    `yaml:"-"`
	Codes   []StatusRange  `yaml:"-"`
}

// StatusRange is an inclusive range of http status codes
type StatusRange struct{ Min, Max int }

// compile parses Val, so that a mistake is reported when the config is loaded
// instead of silently skewing every probe
func (r *FailIfRecord) compile() (err error) {
	if r.Val == "" && r.Mod != FailIf_SSL && r.Mod != "" {
		return errors.New("val (pattern/expression) cannot be empty")
	}

	switch r.Mod {
	case FailIf_SSL:
	case FailIf_BodyMatchesRegexp:
		r.Regexp, err = regexp.Compile(r.Val)
	case FailIf_HeaderMatchesRegexp:
		name, pattern, ok := strings.Cut(r.Val, ":")
		if !ok || name == "" {
			return fmt.Errorf("expected 'name:value_regexp', got '%s'", r.Val)
		}
		r.Header = name
		r.Regexp, err = regexp.Compile(pattern)
	case FailIf_BodyJsonMatchesCEL:
		r.Program, err = compileCEL(r.Val)
	case FailIf_StatusCodeMatches:
		r.Codes, err = parseStatusRanges(r.Val)
	case "":
		return errors.New("mod is required")
	default:
		return fmt.Errorf("unknown module '%s'", r.Mod)
	}

	return err
}

func compileCEL(expression string) (cel.Program, error) {
	env, err := cel.NewEnv(cel.Variable("body", cel.DynType))
	if err != nil {
		return nil, fmt.Errorf("failed to construct CEL environment due: %v", err)
	}

	ast, issues := env.Compile(expression)
	if issues != nil && issues.Err() != nil {
		return nil, fmt.Errorf("failed to compile CEL:%s due: %v", expression, issues.Err())
	}
	if t := ast.OutputType(); !t.IsExactType(cel.BoolType) && !t.IsExactType(cel.DynType) {
		return nil, fmt.Errorf("CEL:%s must evaluate to a boolean, not %s", expression, t)
	}

	return env.Program(ast, cel.InterruptCheckFrequency(100))
}

// parseStatusRanges reads a list such as "200,301-399,500"
func parseStatusRanges(list string) ([]StatusRange, error) {
	var out []StatusRange

	for item := range strings.SplitSeq(list, ",") {
		lo, hi, isRange := strings.Cut(item, "-")
		if !isRange {
			hi = lo
		}

		low, err := strconv.Atoi(strings.TrimSpace(lo))
		if err != nil {
			return nil, fmt.Errorf("invalid status code '%s'", item)
		}
		high, err := strconv.Atoi(strings.TrimSpace(hi))
		if err != nil || high < low {
			return nil, fmt.Errorf("invalid status code range '%s'", item)
		}

		out = append(out, StatusRange{Min: low, Max: high})
	}

	return out, nil
}
