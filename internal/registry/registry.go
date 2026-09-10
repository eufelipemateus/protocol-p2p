package registry

import (
	"context"
	"errors"
	"felipemateus.dev/protocol-p2p/pkg/types"
	"net/netip"
	"time"
)

var (
	ErrNotFound = errors.New("registration not found")
	ErrTooMany  = errors.New("too many registrations")
	ErrReplay   = errors.New("replayed nonce")
)

type Limits struct{ MaxPerPeer, MaxPerIP int }
type Registry interface {
	Register(context.Context, types.ServiceRegistration, Limits) (types.ServiceRegistration, error)
	Refresh(context.Context, string, string, types.Transport, netip.Addr, time.Time, time.Time) (types.ServiceRegistration, error)
	Unregister(context.Context, string, string, types.Transport) error
	Discover(context.Context, string, types.DiscoverFilter, time.Time) ([]types.ServiceRegistration, error)
	UseNonce(context.Context, string, string, time.Duration) error
	Allow(context.Context, string, string, float64, int) (bool, error)
	Cleanup(context.Context, time.Time) (int, error)
	Ready(context.Context) error
	Close() error
}
