package extra

import (
	"encoding/base64"
	"strings"
)

var urlSafeToStd = strings.NewReplacer("-", "+", "_", "/")

// DecodeBase64 accepts every base64 flavour seen in share links: standard or
// url-safe alphabet, with or without padding
func DecodeBase64(s string) ([]byte, error) {
	s, _, _ = strings.Cut(s, "=")
	return base64.RawStdEncoding.DecodeString(urlSafeToStd.Replace(s))
}
