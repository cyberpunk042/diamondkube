//go:build !js

package guard

import (
	"context"
	"net"
)

// dial is nil, so connections open the way Go does it by itself. In a browser, it's different.
var dial func(ctx context.Context, network, address string) (net.Conn, error)
