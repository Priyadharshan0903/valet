// Package valeturl decides which Valet addresses a client may talk to.
package valeturl

import (
	"errors"
	"net/netip"
	"net/url"
)

// Parse accepts a base URL such as https://api.example.com. Plain http is
// allowed only for a loopback address, in local dev (E5).
func Parse(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("the Valet URL must look like https://api.example.com, with no path")
	}
	u.Path = ""
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && IsLoopback(u.Hostname()):
	default:
		return nil, errors.New("the Valet URL must use https, unless it is a loopback address such as http://127.0.0.1:8787")
	}
	return u, nil
}

// IsLoopback reports whether host is "localhost" or a loopback IP. Other names
// are refused without a DNS lookup, because DNS decides where they point.
func IsLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}
