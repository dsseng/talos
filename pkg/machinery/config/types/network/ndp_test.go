// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package network_test

import (
	_ "embed"
	"testing"

	"github.com/siderolabs/gen/optional"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/siderolabs/talos/pkg/machinery/config/configloader"
	"github.com/siderolabs/talos/pkg/machinery/config/encoder"
	"github.com/siderolabs/talos/pkg/machinery/config/types/network"
)

//go:embed testdata/ndpconfig.yaml
var expectedNDPConfigDocument []byte

func TestNDPConfigMarshalStability(t *testing.T) {
	t.Parallel()

	cfg := network.NewNDPConfigV1Alpha1("enp0s3")
	cfg.ConfigEnabled = new(false)

	marshaled, err := encoder.NewEncoder(cfg, encoder.WithComments(encoder.CommentsDisabled)).Encode()
	require.NoError(t, err)

	t.Log(string(marshaled))

	assert.Equal(t, expectedNDPConfigDocument, marshaled)
}

func TestNDPConfigUnmarshal(t *testing.T) {
	t.Parallel()

	provider, err := configloader.NewFromBytes(expectedNDPConfigDocument)
	require.NoError(t, err)

	docs := provider.Documents()
	require.Len(t, docs, 1)

	assert.Equal(t, &network.NDPConfigV1Alpha1{
		MetaAPIVersion: "v1alpha1",
		MetaKind:       network.NDPKind,
		MetaName:       "enp0s3",
		ConfigEnabled:  new(false),
	}, docs[0])

	require.Len(t, provider.NetworkNDPConfigs(), 1)
	assert.Equal(t, optional.Some(false), provider.NetworkNDPConfigs()[0].Enabled())
}

func TestNDPConfigEnabled(t *testing.T) {
	t.Parallel()

	cfg := network.NewNDPConfigV1Alpha1("enp0s3")
	assert.Equal(t, optional.None[bool](), cfg.Enabled())

	cfg.ConfigEnabled = new(true)
	assert.Equal(t, optional.Some(true), cfg.Enabled())
}

func TestNDPConfigValidate(t *testing.T) {
	t.Parallel()

	warnings, err := network.NewNDPConfigV1Alpha1("enp0s3").Validate(validationMode{})
	assert.NoError(t, err)
	assert.Empty(t, warnings)

	_, err = network.NewNDPConfigV1Alpha1("").Validate(validationMode{})
	assert.EqualError(t, err, "name must be specified")
}
