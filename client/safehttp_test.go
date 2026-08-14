package client

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestIsPrivateOrReserved(t *testing.T) {
	bad := []string{
		"127.0.0.1", "::1",
		"10.0.0.1", "172.16.0.1", "192.168.1.1",
		"::ffff:10.0.0.1", "::ffff:172.16.0.1", "::ffff:192.168.1.1", // IPv4 mapped, the common WAF bypass
		"::ffff:127.0.0.1", "::ffff:169.254.169.254",
		"169.254.169.254", "fe80::1",
		"100.64.0.1", "192.0.0.1", "198.18.0.1",
		"0.0.0.0", "::", "224.0.0.1", "ff02::1", "fd00::1",
		"2002:0a00:0001::", "64:ff9b::a9fe:a9fe", "255.255.255.255",
	}
	for _, s := range bad {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("test bug: %q did not parse", s)
		}
		if !IsPrivateOrReserved(ip) {
			t.Errorf("IsPrivateOrReserved(%s) = false, want true", s)
		}
	}
	for _, s := range []string{"93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946", "8.8.8.8"} {
		if IsPrivateOrReserved(net.ParseIP(s)) {
			t.Errorf("IsPrivateOrReserved(%s) = true, want false", s)
		}
	}
	if !IsPrivateOrReserved(nil) {
		t.Error("IsPrivateOrReserved(nil) = false, want true (fail closed)")
	}
}

type fakeResolver map[string][]string

func (f fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	ips, ok := f[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	out := make([]net.IPAddr, len(ips))
	for i, s := range ips {
		out[i] = net.IPAddr{IP: net.ParseIP(s)}
	}
	return out, nil
}

type dialRecorder struct{ addr string }

func (d *dialRecorder) dial(_ context.Context, _, address string) (net.Conn, error) {
	d.addr = address
	return nil, nil
}

func TestSafeDialBlocksAHostResolvingInternal(t *testing.T) {
	rec := &dialRecorder{}
	_, err := safeDialContext(fakeResolver{"evil.example": {"169.254.169.254"}}, rec.dial)(context.Background(), "tcp", "evil.example:443")
	if err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("err = %v, want a blocked error", err)
	}
	if rec.addr != "" {
		t.Fatalf("dialled %q; must not connect", rec.addr)
	}
}

func TestSafeDialBlocksMappedPrivate(t *testing.T) {
	rec := &dialRecorder{}
	_, err := safeDialContext(fakeResolver{"x.example": {"::ffff:10.0.0.1"}}, rec.dial)(context.Background(), "tcp", "x.example:443")
	if err == nil || !strings.Contains(err.Error(), "private") {
		t.Fatalf("err = %v, want a private-address block", err)
	}
}

func TestSafeDialPinsThePublicAddress(t *testing.T) {
	rec := &dialRecorder{}
	if _, err := safeDialContext(fakeResolver{"good.example": {"93.184.216.34"}}, rec.dial)(context.Background(), "tcp", "good.example:443"); err != nil {
		t.Fatalf("public host refused: %v", err)
	}
	if rec.addr != "93.184.216.34:443" {
		t.Fatalf("dialled %q, want the checked IP (the pin)", rec.addr)
	}
}

func TestSafeDialFailsClosedOnLookupFailure(t *testing.T) {
	rec := &dialRecorder{}
	_, err := safeDialContext(fakeResolver{}, rec.dial)(context.Background(), "tcp", "nope.example:443")
	if err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("err = %v, want a blocked error", err)
	}
}

func TestSafeDialRefusesIfAnyResolvedAddressIsInternal(t *testing.T) {
	rec := &dialRecorder{}
	_, err := safeDialContext(fakeResolver{"mixed.example": {"93.184.216.34", "10.1.2.3"}}, rec.dial)(context.Background(), "tcp", "mixed.example:443")
	if err == nil {
		t.Fatal("a host with a public AND internal address was allowed")
	}
	if rec.addr != "" {
		t.Fatal("must not dial a host with an internal address in its record")
	}
}
