package log

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// TestControlCharactersAreQuoted asserts a value cannot forge a log line of its own
func TestControlCharactersAreQuoted(t *testing.T) {
	var out bytes.Buffer
	logger := slog.New(NewModuleHandler(&out, &ModuleHandlerOptions{}))

	logger.Info("probe", "target", "http://x/\n[ERROR] forged", "scope", "plain value")

	if n := strings.Count(out.String(), "\n"); n != 1 {
		t.Errorf("one record took %d lines:\n%s", n, out.String())
	}
	if !strings.Contains(out.String(), "scope:plain value") {
		t.Errorf("ordinary value was altered:\n%s", out.String())
	}
}
