package collector

import (
	"context"

	"github.com/void0x14/BulletProofFreeTokenHunter/internal/model"
)

// Sink is what collectors feed. The pipeline processor implements it.
type Sink interface {
	Submit(ctx context.Context, it *model.Item) (bool, error)
	Known(ctx context.Context, source, externalID string) bool
	AddGateway(ctx context.Context, baseURL, source, sourceURL, provider string) error
}
