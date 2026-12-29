package protocol

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/quyxishi/whitebox/internal/serial/xray/outbound/extra"
)

/*
	{
	  "email": "love@xray.com",
	  "address": "1.2.3.4",
	  "port": 443,
	  "method": "cipher",
	  "password": "password",
	  "level": 0
	}
*/
type ShadowsocksOutbound struct {
	Email    string `json:"email,omitempty"`
	Address  string `json:"address,omitempty"`
	Port     int    `json:"port,omitempty"`
	Method   string `json:"method,omitempty"`
	Password string `json:"password,omitempty"`
	Level    int    `json:"level,omitempty"`
}

func ParseShadowsocksOutbound(con *extra.ConnectionExtra) (out ShadowsocksOutbound, err error) {
	port, err := strconv.Atoi(con.URL.Port())
	if err != nil {
		return out, err
	}

	if plugin := con.Query.Get("plugin"); plugin != "" {
		return out, fmt.Errorf("shadowsocks plugin %q is not supported", plugin)
	}

	// SIP002 userinfo is base64 or, for the 2022 ciphers, percent-encoded text
	secret := con.Secret()
	if !strings.Contains(secret, ":") {
		raw, err := extra.DecodeBase64(secret)
		if err != nil {
			return out, err
		}
		secret = string(raw)
	}

	// only the first colon separates: 2022 passwords may contain more of them
	method, password, ok := strings.Cut(secret, ":")
	if !ok {
		return out, errors.New("shadowsocks userinfo is not in the method:password form")
	}

	out = ShadowsocksOutbound{
		Email:    con.URL.Fragment,
		Address:  con.URL.Hostname(),
		Port:     port,
		Method:   method,
		Password: password,
		Level:    1,
	}

	return out, nil
}
