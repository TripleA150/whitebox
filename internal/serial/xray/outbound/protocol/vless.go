package protocol

import (
	"cmp"
	"strconv"

	"github.com/quyxishi/whitebox/internal/serial/xray/outbound/extra"
)

/*
	{
		"address": "1.2.3.4",
		"port": 443,
		"id": "a0b642ef-0023-4961-b8d6-49aabf3b5c28",
		"email": "t@t.tt",
		"encryption": "none"
	}
*/
type VlessOutbound struct {
	Address    string `json:"address,omitempty"`
	Port       int    `json:"port,omitempty"`
	ID         string `json:"id,omitempty"`
	Email      string `json:"email,omitempty"`
	Encryption string `json:"encryption,omitempty"`
	Flow       string `json:"flow,omitempty"`
}

func ParseVlessOutbound(con *extra.ConnectionExtra) (out VlessOutbound, err error) {
	port, err := strconv.Atoi(con.URL.Port())
	if err != nil {
		return out, err
	}

	out = VlessOutbound{
		Address:    con.URL.Hostname(),
		Port:       port,
		ID:         con.URL.User.Username(),
		Email:      cmp.Or(con.URL.Fragment, "t@t.tt"),
		Encryption: cmp.Or(con.Query.Get("encryption"), "none"),
		Flow:       con.Query.Get("flow"),
	}

	return out, nil
}
