// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package qemu_test

import (
	"net/netip"
	"testing"

	"github.com/siderolabs/gen/xslices"
	"github.com/stretchr/testify/assert"

	"github.com/siderolabs/talos/pkg/machinery/config"
	configconfig "github.com/siderolabs/talos/pkg/machinery/config/config"
	"github.com/siderolabs/talos/pkg/provision"
	"github.com/siderolabs/talos/pkg/provision/providers/qemu"
)

func TestNet0DHCPDocuments(t *testing.T) {
	t.Parallel()

	dualStack := []netip.Prefix{netip.MustParsePrefix("10.5.0.0/24"), netip.MustParsePrefix("fd00:5::/64")}

	for _, test := range []struct {
		name     string
		req      provision.NetworkRequest
		contract *config.VersionContract
		expected []string
	}{
		{
			name:     "dual-stack without RA",
			req:      provision.NetworkRequest{CIDRs: dualStack},
			expected: []string{"DHCPv4Config", "DHCPv6Config"},
		},
		{
			name: "dual-stack with RA",
			req: provision.NetworkRequest{
				CIDRs:               dualStack,
				RouterAdvertisement: provision.RouterAdvertisementConfig{Enabled: true, Managed: true},
			},
			expected: []string{"DHCPv4Config"},
		},
		{
			name: "RA with a Talos version which doesn't handle it",
			req: provision.NetworkRequest{
				CIDRs:               dualStack,
				RouterAdvertisement: provision.RouterAdvertisementConfig{Enabled: true, Managed: true},
			},
			contract: config.TalosVersion1_15,
			expected: []string{"DHCPv4Config", "DHCPv6Config"},
		},
		{
			name:     "IPv6-only without RA",
			req:      provision.NetworkRequest{CIDRs: dualStack[1:]},
			expected: []string{"DHCPv6Config"},
		},
		{
			name: "IPv6-only with RA",
			req: provision.NetworkRequest{
				CIDRs:               dualStack[1:],
				RouterAdvertisement: provision.RouterAdvertisementConfig{Enabled: true},
			},
		},
		{
			name: "no DHCP",
			req:  provision.NetworkRequest{CIDRs: dualStack, NoDHCP: true},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			docs := qemu.Net0DHCPDocumentsForTest(test.req, test.contract)

			assert.Equal(t, test.expected, xslices.Map(docs, func(doc configconfig.Document) string { return doc.Kind() }))
		})
	}
}
