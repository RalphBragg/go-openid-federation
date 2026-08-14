package client

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

// SafeHTTPClient returns an *http.Client suitable for Configuration.HttpClient that refuses to connect to
// a private, loopback, link local or otherwise reserved address.
//
// WHY THIS EXISTS. BuildTrustChain and the resolve / fetch server handlers fetch a CALLER SUPPLIED entity
// id server side (see internal/entity_configuration and internal/subordinate_statement). The only gate is
// model.ValidateEntityIdentifier, which checks the URL shape and NOT the address it resolves to. A consumer
// that passes a plain http.DefaultClient therefore exposes a server side request forgery: a caller can
// make the process issue GET requests to internal addresses, including via a DNS name that resolves to one,
// which a URL string check and an upstream WAF cannot catch.
//
// This client closes it at the transport. Its dialer resolves the host, refuses if ANY resolved address is
// private or reserved, and dials the exact address it checked, on the leaf request and on every redirect
// hop. That covers IP literals in any notation (an IPv4 mapped IPv6 literal is judged as its IPv4 form), a
// DNS name that resolves internally (resolution happens in the dialer), and DNS rebinding (the address
// checked is the address dialled). It fails closed on an unparseable address and a failed lookup. TLS SNI
// and certificate validation stay on the original hostname; only the TCP connection is pinned.
func SafeHTTPClient(timeout time.Duration) *http.Client {
	base := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           safeDialContext(net.DefaultResolver, base.DialContext),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return fmt.Errorf("blocked: redirect to a non-https URL (%s)", req.URL.Scheme)
			}
			if len(via) >= 5 {
				return fmt.Errorf("blocked: too many redirects")
			}
			return nil
		},
	}
}

// resolver is the DNS seam, satisfied by net.DefaultResolver and overridable in tests.
type resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

func safeDialContext(res resolver, dial dialFunc) dialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("blocked: malformed address %q: %w", address, err)
		}
		addrs, err := res.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("blocked: cannot resolve %q: %w", host, err)
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("blocked: %q resolved to no address", host)
		}
		for _, a := range addrs {
			if IsPrivateOrReserved(a.IP) {
				return nil, fmt.Errorf("blocked: %q resolves to a private or reserved address (%s)", host, a.IP)
			}
		}
		return dial(ctx, network, net.JoinHostPort(addrs[0].IP.String(), port))
	}
}

// IsPrivateOrReserved reports whether an address must never be the target of an externally influenced
// fetch. It fails closed: a nil or unparseable address returns true.
func IsPrivateOrReserved(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		return badV4(v4)
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if len(ip) == net.IPv6len {
		// 6to4 (2002::/16) and NAT64 (64:ff9b::/96) carry an embedded IPv4 address that reaches whatever
		// answers it, so judge the embedded bytes rather than the wrapper.
		if ip[0] == 0x20 && ip[1] == 0x02 {
			return badV4(net.IPv4(ip[2], ip[3], ip[4], ip[5]).To4())
		}
		if ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xff && ip[3] == 0x9b {
			return badV4(net.IPv4(ip[12], ip[13], ip[14], ip[15]).To4())
		}
	}
	return false
}

func badV4(v4 net.IP) bool {
	if v4 == nil {
		return true
	}
	ip := net.IP(v4)
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	switch {
	case v4[0] == 0: // 0.0.0.0/8
		return true
	case v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127: // carrier grade NAT
		return true
	case v4[0] == 192 && v4[1] == 0 && v4[2] == 0: // 192.0.0.0/24
		return true
	case v4[0] == 198 && (v4[1] == 18 || v4[1] == 19): // benchmarking
		return true
	case v4[0] >= 240: // reserved / broadcast
		return true
	}
	return false
}
