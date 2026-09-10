// Package discovery contains optional discovery-domain extension points.
package discovery

import (
	"context"

	"felipemateus.dev/protocol-p2p/pkg/types"
)

// ReachabilityChecker is reserved for an opt-in future probe. V1 provides no
// implementation and never relays traffic.
type ReachabilityChecker interface {
	Check(context.Context, types.Endpoint) (Result, error)
}

type Result struct {
	Reachable bool
	Detail    string
}
