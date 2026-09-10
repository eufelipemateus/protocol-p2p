package types

import (
	"net/netip"
	"testing"
)

func TestEndpoint(t *testing.T) {
	e := Endpoint{IP: netip.MustParseAddr("2001:db8::1"), Port: 4747, Transport: TransportQUIC}
	if e.String() != "[2001:db8::1]:4747" {
		t.Fatal(e.String())
	}
}
func FuzzEndpoint(f *testing.F) {
	f.Add("2001:db8::1")
	f.Add("::ffff:192.0.2.1")
	f.Fuzz(func(t *testing.T, s string) {
		if ip, e := netip.ParseAddr(s); e == nil {
			_ = (Endpoint{IP: ip, Port: 1}).String()
		}
	})
}
