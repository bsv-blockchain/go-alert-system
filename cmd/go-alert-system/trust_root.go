package main

import (
	"context"
	"fmt"

	"github.com/bsv-blockchain/go-alert-system/app/config"
	"github.com/bsv-blockchain/go-alert-system/app/models"
	"github.com/bsv-blockchain/go-alert-system/app/models/model"
)

// checkTrustRoot runs the startup trust root checks. The configured genesis keys are checked
// (with the RPC connection, unless disabled) before the genesis alert stores them. The chain
// is always checked when development keys are configured, even with RPC verification disabled,
// since nothing else stops them being trusted. The active keys in the datastore are the trust
// root, and a persisted datastore can hold keys from an earlier configuration, so they are
// checked too once the genesis alert is in place.
func checkTrustRoot(ctx context.Context, appConfig *config.Config, check *trustRootCheck) error {
	if err := check.verify(ctx, appConfig.GenesisKeys, !appConfig.DisableRPCVerification); err != nil {
		return err
	}

	if err := models.CreateGenesisAlert(ctx, model.WithAllDependencies(appConfig)); err != nil {
		return fmt.Errorf("error creating genesis alert: %w", err)
	}

	activeKeys, err := models.GetActivePublicKey(ctx, nil, model.WithAllDependencies(appConfig))
	if err != nil {
		return fmt.Errorf("error getting the active public keys: %w", err)
	}
	keys := make([]string, 0, len(activeKeys))
	for _, key := range activeKeys {
		keys = append(keys, key.Key)
	}
	if err = check.verify(ctx, keys, false); err != nil {
		return fmt.Errorf("active key set in the datastore: %w", err)
	}
	return nil
}

// trustRootCheck refuses development genesis keys (their private keys are public) unless the
// node is on regtest. The node's chain is fetched once, on first use.
type trustRootCheck struct {
	node  config.NodeInterface
	chain string
}

// verify checks the keys against the node's chain. The chain is fetched whenever the keys include
// a development key, and also when verifyRPC is set (which checks the RPC connection on its own).
func (c *trustRootCheck) verify(ctx context.Context, keys []string, verifyRPC bool) error {
	hasDevKeys, err := config.HasDevelopmentKeys(keys)
	if err != nil {
		return err
	}
	if !hasDevKeys && !verifyRPC {
		return nil
	}
	if len(c.chain) == 0 {
		if c.chain, err = c.node.Chain(ctx); err != nil {
			return fmt.Errorf("error talking to Bitcoin node with supplied RPC credentials: %w", err)
		}
	}
	return config.ValidateTrustRoot(keys, c.chain)
}
