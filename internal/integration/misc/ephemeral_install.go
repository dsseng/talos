// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//go:build integration_api && integration_k8s

package misc

import (
	"context"
	"slices"
	"strings"

	"github.com/cosi-project/runtime/pkg/safe"
	"github.com/cosi-project/runtime/pkg/state"

	"github.com/siderolabs/talos/internal/integration/base"
	"github.com/siderolabs/talos/pkg/machinery/client"
	"github.com/siderolabs/talos/pkg/machinery/constants"
	"github.com/siderolabs/talos/pkg/machinery/resources/block"
	"github.com/siderolabs/talos/pkg/machinery/resources/runtime"
)

// bootPartitionLabels are the labels of the partitions the bootloader boots Talos from:
// EFI for sd-boot, BOOT for GRUB.
var bootPartitionLabels = []string{constants.EFIPartitionLabel, constants.BootPartitionLabel}

// talosPartitionLabels are the labels of the partitions which might be created by Talos on the system disk.
var talosPartitionLabels = []string{
	constants.EFIPartitionLabel,
	constants.BIOSGrubPartitionLabel,
	constants.BootPartitionLabel,
	constants.MetaPartitionLabel,
	constants.StatePartitionLabel,
	constants.EphemeralPartitionLabel,
}

// VerifyInstalledToDisk asserts that the ephemeral nodes are installed to disk and booted from it:
//
//   - the boot partition (EFI or BOOT) and META are on the system disk, while STATE and EPHEMERAL
//     are not (they are tmpfs);
//   - the node was booted from the boot partition on that disk (i.e. the bootloader entry works);
//   - the unattended install reports the node as installed.
func VerifyInstalledToDisk(ctx context.Context, nodes []string, suite *base.K8sSuite) {
	for _, node := range nodes {
		nodeCtx := client.WithNode(ctx, node)

		meta, err := safe.StateGetByID[*block.VolumeStatus](nodeCtx, suite.Client.State(), constants.MetaPartitionLabel)
		suite.Require().NoError(err, "node %s META volume", node)
		suite.Require().Equal(block.VolumePhaseReady, meta.TypedSpec().Phase, "node %s META should be on disk", node)
		suite.Require().Equal(block.VolumeTypePartition, meta.TypedSpec().Type, "node %s META should be a partition", node)

		systemDisk := meta.TypedSpec().ParentLocation
		suite.Require().NotEmpty(systemDisk, "node %s META parent disk", node)

		partitions := diskPartitions(nodeCtx, suite, systemDisk)

		labels := make([]string, 0, len(partitions))
		for _, partition := range partitions {
			labels = append(labels, partition.TypedSpec().PartitionLabel)
		}

		suite.Assert().Contains(labels, constants.MetaPartitionLabel, "node %s partitions on %s", node, systemDisk)
		suite.Assert().True(
			slices.ContainsFunc(labels, func(label string) bool { return slices.Contains(bootPartitionLabels, label) }),
			"node %s should have a boot partition on %s, got %v", node, systemDisk, labels,
		)
		suite.Assert().NotContains(labels, constants.StatePartitionLabel, "node %s should have no STATE partition on disk", node)
		suite.Assert().NotContains(labels, constants.EphemeralPartitionLabel, "node %s should have no EPHEMERAL partition on disk", node)

		// the node should be booted from the installed boot partition, not via a kernel/ISO passed by the hypervisor
		bootPartition, err := safe.StateGetByID[*runtime.BootPartitionStatus](nodeCtx, suite.Client.State(), runtime.BootPartitionStatusID)
		suite.Require().NoError(err, "node %s should be booted from disk (BootPartitionStatus)", node)

		suite.Assert().True(
			slices.ContainsFunc(partitions, func(partition *block.DiscoveredVolume) bool {
				return slices.Contains(bootPartitionLabels, partition.TypedSpec().PartitionLabel) &&
					strings.EqualFold(partition.TypedSpec().PartitionUUID, bootPartition.TypedSpec().PartitionUUID)
			}),
			"node %s booted from partition %q, which is not a boot partition on %s", node, bootPartition.TypedSpec().PartitionUUID, systemDisk,
		)

		installStatus, err := safe.StateGetByID[*runtime.UnattendedInstallStatus](nodeCtx, suite.Client.State(), runtime.UnattendedInstallStatusID)
		suite.Require().NoError(err, "node %s unattended install status", node)
		suite.Assert().Equal(runtime.UnattendedInstallPhaseInstalled, installStatus.TypedSpec().Phase, "node %s install phase", node)
		suite.Assert().Empty(installStatus.TypedSpec().Error, "node %s install error", node)
	}
}

// VerifyNotInstalled asserts that the ephemeral nodes run purely from memory: nothing is installed to disk,
// and the nodes are booted from the kernel passed by the hypervisor.
func VerifyNotInstalled(ctx context.Context, nodes []string, suite *base.K8sSuite) {
	for _, node := range nodes {
		nodeCtx := client.WithNode(ctx, node)

		meta, err := safe.StateGetByID[*block.VolumeStatus](nodeCtx, suite.Client.State(), constants.MetaPartitionLabel)
		if err == nil {
			suite.Assert().NotEqual(block.VolumePhaseReady, meta.TypedSpec().Phase, "node %s META should not be on disk", node)
		} else {
			suite.Require().True(state.IsNotFoundError(err), "node %s META volume: %v", node, err)
		}

		volumes, err := safe.StateListAll[*block.DiscoveredVolume](nodeCtx, suite.Client.State())
		suite.Require().NoError(err)

		for volume := range volumes.All() {
			suite.Assert().NotContains(
				talosPartitionLabels, volume.TypedSpec().PartitionLabel,
				"node %s should have no Talos partitions on disk, found %s", node, volume.TypedSpec().DevPath,
			)
		}

		_, err = safe.StateGetByID[*runtime.BootPartitionStatus](nodeCtx, suite.Client.State(), runtime.BootPartitionStatusID)
		suite.Assert().True(state.IsNotFoundError(err), "node %s should not be booted from disk: %v", node, err)

		_, err = safe.StateGetByID[*runtime.UnattendedInstallStatus](nodeCtx, suite.Client.State(), runtime.UnattendedInstallStatusID)
		suite.Assert().True(state.IsNotFoundError(err), "node %s should have no unattended install: %v", node, err)
	}
}

// diskPartitions returns the partitions discovered on the disk.
func diskPartitions(ctx context.Context, suite *base.K8sSuite, disk string) []*block.DiscoveredVolume {
	volumes, err := safe.StateListAll[*block.DiscoveredVolume](ctx, suite.Client.State())
	suite.Require().NoError(err)

	var partitions []*block.DiscoveredVolume

	for volume := range volumes.All() {
		if volume.TypedSpec().Type == "partition" && volume.TypedSpec().ParentDevPath == disk {
			partitions = append(partitions, volume)
		}
	}

	return partitions
}
