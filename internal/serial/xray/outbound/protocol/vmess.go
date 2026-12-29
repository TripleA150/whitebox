package protocol

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/quyxishi/whitebox/internal/serial/xray/outbound/extra"
)

/*
	{
		"address": "1.2.3.4",
		"port": 443,
		"id": "b7522c89-1810-47e6-a103-b425286da3bc",
		"email": "t@t.tt",
		"security": "auto"
	}
*/
type VmessOutbound struct {
	Address  string `json:"address,omitempty"`
	Port     int    `json:"port,omitempty"`
	ID       string `json:"id,omitempty"`
	Email    string `json:"email,omitempty"`
	Security string `json:"security,omitempty"`
}

func ParseVmessOutbound(con *extra.ConnectionExtra) (out VmessOutbound, err error) {
	if con.VmessInner == nil {
		return VmessOutbound{}, errors.New("extra.ConnectionExtra.VmessInner is nil")
	}
	inner := *con.VmessInner

	out = VmessOutbound{
		Address:  extra.GetOrDefault[string, string](inner, "add"),
		ID:       extra.GetOrDefault[string, string](inner, "id"),
		Email:    extra.GetOr(inner, "ps", "t@t.tt"),
		Security: extra.GetOr(inner, "scy", "auto"),
	}
	if out.Address == "" || out.ID == "" {
		return VmessOutbound{}, errors.New("vmess link must have non-empty 'add' and 'id'")
	}

	// generators disagree on whether the port is a number or a string
	out.Port, err = strconv.Atoi(fmt.Sprint(inner["port"]))
	if err != nil {
		return VmessOutbound{}, fmt.Errorf("vmess link has an invalid port: %v", err)
	}

	return out, nil
}
