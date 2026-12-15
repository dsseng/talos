// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package network

//docgen:jsonschema

import (
	"errors"

	"github.com/siderolabs/gen/optional"

	"github.com/siderolabs/talos/pkg/machinery/config/config"
	"github.com/siderolabs/talos/pkg/machinery/config/internal/registry"
	"github.com/siderolabs/talos/pkg/machinery/config/types/meta"
	"github.com/siderolabs/talos/pkg/machinery/config/validation"
)

// NDPKind is a NDP config document kind.
const NDPKind = "NDPConfig"

func init() {
	registry.Register(NDPKind, func(version string) config.Document {
		switch version {
		case "v1alpha1": //nolint:goconst
			return &NDPConfigV1Alpha1{}
		default:
			return nil
		}
	})
}

// Check interfaces.
var (
	_ config.NetworkNDPConfig = &NDPConfigV1Alpha1{}
	_ config.NamedDocument    = &NDPConfigV1Alpha1{}
	_ config.Validator        = &NDPConfigV1Alpha1{}
)

// NDPConfigV1Alpha1 is a config document to configure handling of IPv6 Router Advertisements (NDP) on a network link.
//
// By default, Router Advertisements are handled on physical links which have no explicit IPv6 configuration
// (no DHCPv6 and no static IPv6 addresses): DNS servers advertised via RDNSS are used,
// and DHCPv6 is started when routers set the Managed flag.
//
//	examples:
//	  - value: exampleNDPConfigV1Alpha1()
//	alias: NDPConfig
//	schemaRoot: true
//	schemaMeta: v1alpha1/NDPConfig
type NDPConfigV1Alpha1 struct {
	meta.Meta `yaml:",inline"`

	//   description: |
	//     Name of the link (interface).
	//
	//   examples:
	//    - value: >
	//       "enp0s2"
	//   schemaRequired: true
	MetaName string `yaml:"name"`
	//   description: |
	//     Enable or disable handling of Router Advertisements on the link.
	//
	//     If not set, Router Advertisements are handled only if the link is physical and has no explicit IPv6 configuration.
	//     Setting it to true handles them even on links with explicit IPv6 configuration.
	ConfigEnabled *bool `yaml:"enabled,omitempty"`
}

// NewNDPConfigV1Alpha1 creates a new NDPConfig config document.
func NewNDPConfigV1Alpha1(name string) *NDPConfigV1Alpha1 {
	return &NDPConfigV1Alpha1{
		MetaKind:       NDPKind,
		MetaAPIVersion: "v1alpha1",
		MetaName:       name,
	}
}

func exampleNDPConfigV1Alpha1() *NDPConfigV1Alpha1 {
	cfg := NewNDPConfigV1Alpha1("enp0s2")
	cfg.ConfigEnabled = new(false)

	return cfg
}

// Clone implements config.Document interface.
func (s *NDPConfigV1Alpha1) Clone() config.Document {
	return s.DeepCopy()
}

// Name implements config.NamedDocument interface.
func (s *NDPConfigV1Alpha1) Name() string {
	return s.MetaName
}

// NetworkNDPConfig implements config.NetworkNDPConfig interface.
func (s *NDPConfigV1Alpha1) NetworkNDPConfig() {}

// Enabled implements config.NetworkNDPConfig interface.
func (s *NDPConfigV1Alpha1) Enabled() optional.Optional[bool] {
	if s.ConfigEnabled == nil {
		return optional.None[bool]()
	}

	return optional.Some(*s.ConfigEnabled)
}

// Validate implements config.Validator interface.
func (s *NDPConfigV1Alpha1) Validate(validation.RuntimeMode, ...validation.Option) ([]string, error) {
	if s.MetaName == "" {
		return nil, errors.New("name must be specified")
	}

	return nil, nil
}
