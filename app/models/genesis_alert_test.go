package models

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"time"

	"github.com/bsv-blockchain/go-alert-system/app/models/model"
)

// TestCreateGenesisAlert_Timestamp pins the genesis alert's signed time to
// 2023-11-01 01:01:01 UTC, read from bytes 8-16 of the stored message header.
func (ts *TestSuite) TestCreateGenesisAlert_Timestamp() {
	ctx := context.Background()
	ts.Require().NoError(CreateGenesisAlert(ctx, model.WithAllDependencies(ts.Dependencies)))

	genesis, err := GetAlertMessageBySequenceNumber(ctx, 0, model.WithAllDependencies(ts.Dependencies))
	ts.Require().NoError(err)
	ts.Require().NotNil(genesis)

	raw, err := hex.DecodeString(genesis.Raw)
	ts.Require().NoError(err)
	ts.Require().GreaterOrEqual(len(raw), 16)

	want := uint64(time.Date(2023, time.November, 1, 1, 1, 1, 0, time.UTC).Unix()) //nolint:gosec // positive constant
	ts.Equal(want, binary.LittleEndian.Uint64(raw[8:16]))
}
