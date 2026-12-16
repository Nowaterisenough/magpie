package provider

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"time"

	"github.com/yetone/magpie/internal/netguard"
)

func safeQuotaPath(s string) bool {
	return strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") && !strings.ContainsAny(s, "?#%{}\\") && (path.Clean(s) == s || path.Clean(s)+"/" == s)
}

// Only this exchange uses the transport. It keeps TLS verification for the
// original name, and never delegates DNS or dialing to a proxy or a provider.
var quotaLoginClient = newQuotaLoginClient

func newQuotaLoginClient() *http.Client {
	tr := &http.Transport{
		DialContext:            dialQuotaPublic,
		TLSHandshakeTimeout:    8 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		DisableCompression:     true,
	}
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func dialQuotaPublic(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port != "443" {
		return nil, errors.New("invalid quota address")
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if !publicQuotaAnswers(addrs) {
		return nil, errors.New("quota login needs a public address")
	}
	// Dial only the checked IPs. The HTTP request still carries the hostname.
	var d net.Dialer
	for _, ip := range addrs {
		var conn net.Conn
		conn, err = d.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, err
}

func publicQuotaAnswers(addrs []netip.Addr) bool {
	if len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		if a.Zone() != "" || !a.Unmap().IsGlobalUnicast() || !netguard.Public(a) {
			return false
		}
	}
	return true
}
