// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//go:build integration_api

package api

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/cosi-project/runtime/pkg/resource/rtestutils"
	"github.com/cosi-project/runtime/pkg/safe"
	"github.com/siderolabs/gen/xslices"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/siderolabs/talos/internal/integration/base"
	"github.com/siderolabs/talos/pkg/machinery/client"
	"github.com/siderolabs/talos/pkg/machinery/resources/network"
)

// NDPSuite verifies handling of the Router Advertisements sent by the QEMU provisioner (--ipv6-ra flags).
type NDPSuite struct {
	base.APISuite
}

// SuiteName implements base.Suite.
func (suite *NDPSuite) SuiteName() string {
	return "api.NDPSuite"
}

type ndpFeatures struct {
	managed, rdnss, autonomous bool
}

func (suite *NDPSuite) features() ndpFeatures {
	var features ndpFeatures

	for feature := range strings.SplitSeq(suite.IPv6RA, ",") {
		switch strings.TrimSpace(feature) {
		case "managed":
			features.managed = true
		case "rdnss":
			features.rdnss = true
		case "autonomous":
			features.autonomous = true
		case "none":
		default:
			suite.T().Fatalf("unknown -talos.ipv6-ra feature %q", feature)
		}
	}

	return features
}

// TestRouterAdvertisements checks that the NDP operator runs on the management link, starts DHCPv6 only if
// the Managed flag is set, and publishes RDNSS servers only if they are advertised.
//
//nolint:gocyclo
func (suite *NDPSuite) TestRouterAdvertisements() {
	if suite.IPv6RA == "" {
		suite.T().Skip("enable with -talos.ipv6-ra (requires a cluster created with --ipv6 and the matching --ipv6-ra-* flags)")
	}

	if !suite.IPv6Enabled {
		suite.T().Skip("requires IPv6")
	}

	features := suite.features()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	nodes := suite.DiscoverNodeInternalIPs(ctx)
	require.NotEmpty(suite.T(), nodes)

	for _, node := range nodes {
		suite.Run(node, func() {
			nodeCtx := client.WithNode(ctx, node)
			link := suite.managementLink(nodeCtx, node)

			// net0 only has DHCPv4 configured (or nothing), so the NDP operator runs by default
			rtestutils.AssertResource(nodeCtx, suite.T(), suite.Client.State(), "ndp/"+link,
				func(spec *network.OperatorSpec, asrt *assert.Assertions) {
					asrt.Equal(network.OperatorNDP, spec.TypedSpec().Operator)
				},
				rtestutils.WithNamespace(network.NamespaceName),
			)

			if features.managed {
				// DHCPv6 is requested by the NDP operator, not by the machine configuration
				rtestutils.AssertResource(nodeCtx, suite.T(), suite.Client.State(), "ndp/"+link+"/dhcp6/"+link,
					func(spec *network.OperatorSpec, asrt *assert.Assertions) {
						asrt.Equal(network.OperatorDHCP6, spec.TypedSpec().Operator)
						asrt.Equal(network.ConfigOperator, spec.TypedSpec().ConfigLayer)
					},
					rtestutils.WithNamespace(network.ConfigNamespaceName),
				)

				rtestutils.AssertResource(nodeCtx, suite.T(), suite.Client.State(), "dhcp6/"+link,
					func(spec *network.OperatorSpec, asrt *assert.Assertions) {
						asrt.Equal(network.OperatorDHCP6, spec.TypedSpec().Operator)
					},
					rtestutils.WithNamespace(network.NamespaceName),
				)
			} else {
				rtestutils.AssertNoResource[*network.OperatorSpec](nodeCtx, suite.T(), suite.Client.State(), "dhcp6/"+link,
					rtestutils.WithNamespace(network.NamespaceName),
				)
			}

			if features.managed || features.autonomous {
				suite.Assert().EventuallyWithT(func(collect *assert.CollectT) {
					addresses, err := safe.StateListAll[*network.AddressStatus](nodeCtx, suite.Client.State())
					if !assert.NoError(collect, err) {
						return
					}

					assert.True(collect, slices.ContainsFunc(slices.Collect(addresses.All()), func(address *network.AddressStatus) bool {
						addr := address.TypedSpec().Address.Addr()

						return address.TypedSpec().LinkName == link && addr.Is6() && !addr.IsLinkLocalUnicast()
					}), "no global IPv6 address on %s", link)
				}, time.Minute, time.Second)
			}

			if !features.rdnss {
				rtestutils.AssertNoResource[*network.ResolverSpec](nodeCtx, suite.T(), suite.Client.State(), "ndp/"+link+"/"+network.ResolverID,
					rtestutils.WithNamespace(network.ConfigNamespaceName),
				)

				return
			}

			var servers []netip.Addr

			rtestutils.AssertResource(nodeCtx, suite.T(), suite.Client.State(), "ndp/"+link+"/"+network.ResolverID,
				func(spec *network.ResolverSpec, asrt *assert.Assertions) {
					servers = xslices.Map(spec.TypedSpec().NameServers, func(ns network.NameServerSpec) netip.Addr { return ns.Addr })

					asrt.NotEmpty(servers)

					for _, server := range servers {
						asrt.True(server.Is6(), "RDNSS server %s is not IPv6", server)
					}
				},
				rtestutils.WithNamespace(network.ConfigNamespaceName),
			)

			rtestutils.AssertResource(nodeCtx, suite.T(), suite.Client.State(), network.ResolverID,
				func(status *network.ResolverStatus, asrt *assert.Assertions) {
					resolvers := xslices.Map(status.TypedSpec().NameServers, func(ns network.NameServerSpec) netip.Addr { return ns.Addr })

					for _, server := range servers {
						asrt.Contains(resolvers, server, "RDNSS server is not used")
					}
				},
				rtestutils.WithNamespace(network.NamespaceName),
			)
		})
	}
}

// managementLink resolves the link carrying the node's management IP, rather than relying on link order or names.
func (suite *NDPSuite) managementLink(nodeCtx context.Context, node string) string {
	nodeIP, err := netip.ParseAddr(node)
	require.NoError(suite.T(), err)

	addresses, err := safe.StateListAll[*network.AddressStatus](nodeCtx, suite.Client.State())
	require.NoError(suite.T(), err)

	for address := range addresses.All() {
		if address.TypedSpec().Address.Addr().Unmap() == nodeIP.Unmap() {
			return address.TypedSpec().LinkName
		}
	}

	suite.T().Fatalf("node %s has no interface with its management IP", node)

	return ""
}

func init() {
	allSuites = append(allSuites, new(NDPSuite))
}
