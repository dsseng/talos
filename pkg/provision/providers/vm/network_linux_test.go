// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package vm_test

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/siderolabs/talos/pkg/provision/providers/vm"
)

func TestNoMasqIngressRule(t *testing.T) {
	t.Parallel()

	cidr := netip.MustParsePrefix("2001:db8::/64")

	assert.Equal(t,
		[]string{"-o", "talos1", "--destination", "2001:db8::/64", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
		vm.NoMasqIngressRuleForTest("talos1", cidr, false),
		"by default only replies are allowed",
	)

	assert.Equal(t,
		[]string{"-o", "talos1", "--destination", "2001:db8::/64", "-j", "ACCEPT"},
		vm.NoMasqIngressRuleForTest("talos1", cidr, true),
	)
}
