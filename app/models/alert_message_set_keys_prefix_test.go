package models

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/bitcoinschema/go-bitcoin"
	"github.com/stretchr/testify/require"

	"github.com/bsv-blockchain/go-alert-system/app/config"
	"github.com/bsv-blockchain/go-alert-system/app/models/model"
	"github.com/bsv-blockchain/go-alert-system/internal/testkeys"
)

// TestAlertMessageSetKeysDoTablePrefix processes a set keys alert against datastores whose
// table prefix is not the default "alert_system". Teranode, for example, uses the sqlite
// database name as the prefix, so sqlite:///alert gives "alert", and a name such as
// "alert-store" needs quoting in SQL. The old active keys must be deactivated and the new
// ones made active.
func TestAlertMessageSetKeysDoTablePrefix(t *testing.T) {
	for _, prefix := range []string{config.DatabasePrefix, "alert", "teranode_alert", "alert-store"} {
		t.Run(prefix, func(t *testing.T) {
			t.Setenv(config.EnvironmentKey, config.EnvironmentTest)
			t.Setenv("ALERT_SYSTEM_DATASTORE__TABLE_PREFIX", prefix)

			ctx := t.Context()
			deps, err := config.LoadDependencies(ctx, BaseModels, true)
			require.NoError(t, err)
			t.Cleanup(func() { deps.CloseAll(context.WithoutCancel(ctx)) })
			require.Equal(t, prefix, deps.Datastore.TablePrefix)

			// An existing active key that the set keys alert replaces
			oldKey := NewPublicKey(model.WithAllDependencies(deps), model.New())
			oldKey.Key = "02" + hex.EncodeToString(make([]byte, 32))
			oldKey.Active = true
			require.NoError(t, oldKey.Save(ctx))

			// The new key set
			alert := &AlertMessageSetKeys{
				AlertMessage: *NewAlertMessage(model.WithAllDependencies(deps), model.New()),
				Hash:         "set-keys-hash",
			}
			newPubs := make([]string, 0, setKeysCount)
			for _, priv := range []string{testkeys.Key1, testkeys.Key2, testkeys.Key3, testkeys.Key4, testkeys.Key5} {
				var pub string
				pub, err = bitcoin.PubKeyFromPrivateKeyString(priv, true)
				require.NoError(t, err)
				newPubs = append(newPubs, pub)
			}
			for _, pub := range newPubs {
				var b []byte
				b, err = hex.DecodeString(pub)
				require.NoError(t, err)
				alert.Keys = append(alert.Keys, [33]byte(b))
			}

			require.NoError(t, alert.Do(ctx))

			active, err := GetActivePublicKey(ctx, nil, model.WithAllDependencies(deps))
			require.NoError(t, err)
			activeKeys := make([]string, 0, len(active))
			for _, k := range active {
				activeKeys = append(activeKeys, k.Key)
				require.Equal(t, "set-keys-hash", k.LastUpdateHash)
			}
			require.ElementsMatch(t, newPubs, activeKeys)
		})
	}
}
