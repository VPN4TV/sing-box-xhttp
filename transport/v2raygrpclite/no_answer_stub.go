//go:build !vpn4tv_probe

package v2raygrpclite

import (
	"context"

	M "github.com/sagernet/sing/common/metadata"
)

// VPN4TV: the apps do not watch for a server that never answers; see
// no_answer_probe.go for the build that does.
func watchAnswer(ctx context.Context, _ M.Socksaddr) (context.Context, func()) {
	return ctx, func() {}
}
