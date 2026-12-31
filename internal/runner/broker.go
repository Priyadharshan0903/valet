// Package runner is the local helper behind "valetctl run" (PLAN.md section
// 6.3). It starts a command whose API calls go through Valet, with no change to
// the command. It runs on the caller's machine and never sees a real key.
package runner

import (
	"context"

	"github.com/Priyadharshan0903/valet/internal/api"
	valet "github.com/Priyadharshan0903/valet/sdk/go"
)

// Broker is how the helper talks to Valet. A refusal by Valet is a
// *valet.Error. Any other error means that Valet could not be reached.
type Broker interface {
	Catalog(ctx context.Context) ([]api.CatalogEntry, error)
	Proxy(ctx context.Context, req api.ProxyRequest) (*api.ProxyResponse, error)
}

var _ Broker = (*valet.Client)(nil)
