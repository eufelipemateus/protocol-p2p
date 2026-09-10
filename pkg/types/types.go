// Package types defines the public wire and registry types of Discovery Protocol v1.
package types

import (
	"net/netip"
	"time"
)

type Transport string

const (
	TransportTCP  Transport = "tcp"
	TransportUDP  Transport = "udp"
	TransportQUIC Transport = "quic"
)

func (t Transport) Valid() bool { return t == TransportTCP || t == TransportUDP || t == TransportQUIC }

type Endpoint struct {
	IP        netip.Addr
	Port      uint16
	Transport Transport
}

func (e Endpoint) String() string { return netip.AddrPortFrom(e.IP, e.Port).String() }

type Peer struct {
	ID        string    `json:"id"`
	PublicKey string    `json:"public_key"`
	LastSeen  time.Time `json:"last_seen"`
}

type ServiceRegistration struct {
	PeerID       string            `json:"peer_id"`
	PublicKey    string            `json:"public_key,omitempty"`
	Service      string            `json:"service"`
	IPv6         netip.Addr        `json:"ipv6"`
	Port         uint16            `json:"port"`
	Transport    Transport         `json:"transport"`
	Version      string            `json:"version,omitempty"`
	Capabilities []string          `json:"capabilities,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
	UpdatedAt    time.Time         `json:"updated_at"`
	ExpiresAt    time.Time         `json:"expires_at"`
}

func (r ServiceRegistration) Key() string {
	return r.PeerID + "\x00" + r.Service + "\x00" + string(r.Transport)
}

type DiscoverFilter struct {
	Transport           Transport
	Version, Capability string
	Limit               int
}

type DiscoveredPeer struct {
	PeerID       string            `json:"peer_id"`
	IPv6         string            `json:"ipv6"`
	Port         uint16            `json:"port"`
	Endpoint     string            `json:"endpoint"`
	Transport    Transport         `json:"transport"`
	Version      string            `json:"version,omitempty"`
	Capabilities []string          `json:"capabilities,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
	ExpiresAt    time.Time         `json:"expires_at"`
}

func Discovered(r ServiceRegistration) DiscoveredPeer {
	return DiscoveredPeer{r.PeerID, r.IPv6.String(), r.Port, netip.AddrPortFrom(r.IPv6, r.Port).String(), r.Transport, r.Version, r.Capabilities, r.Metadata, r.ExpiresAt}
}

type RegisterRequest struct {
	PeerID       string            `json:"peer_id"`
	PublicKey    string            `json:"public_key"`
	Service      string            `json:"service"`
	Port         uint16            `json:"port"`
	Transport    Transport         `json:"transport"`
	Version      string            `json:"version,omitempty"`
	Capabilities []string          `json:"capabilities,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
	TTL          int64             `json:"ttl"`
	Timestamp    int64             `json:"timestamp"`
	Nonce        string            `json:"nonce"`
	Signature    string            `json:"signature"`
}
type MutationRequest struct {
	PeerID    string    `json:"peer_id"`
	PublicKey string    `json:"public_key"`
	Service   string    `json:"service"`
	Transport Transport `json:"transport"`
	TTL       int64     `json:"ttl,omitempty"`
	Timestamp int64     `json:"timestamp"`
	Nonce     string    `json:"nonce"`
	Signature string    `json:"signature"`
}
type RegisterResponse struct {
	PeerID    string    `json:"peer_id"`
	Service   string    `json:"service"`
	Endpoint  string    `json:"endpoint"`
	IPv6      string    `json:"ipv6"`
	Port      uint16    `json:"port"`
	Transport Transport `json:"transport"`
	ExpiresIn int64     `json:"expires_in"`
	ExpiresAt time.Time `json:"expires_at"`
}

func RegistrationResponse(r ServiceRegistration, now time.Time) RegisterResponse {
	return RegisterResponse{r.PeerID, r.Service, netip.AddrPortFrom(r.IPv6, r.Port).String(), r.IPv6.String(), r.Port, r.Transport, max(0, int64(r.ExpiresAt.Sub(now).Seconds())), r.ExpiresAt}
}
