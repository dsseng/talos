// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//go:build integration_api && integration_k8s

package misc

import (
	"context"
	"time"

	"github.com/cosi-project/runtime/pkg/safe"

	"github.com/siderolabs/talos/internal/integration/base"
	"github.com/siderolabs/talos/pkg/machinery/client"
	"github.com/siderolabs/talos/pkg/machinery/config/machine"
	"github.com/siderolabs/talos/pkg/machinery/constants"
	"github.com/siderolabs/talos/pkg/machinery/resources/block"
)

// EphemeralWorkersSuite validates clusters where worker nodes (only) are fully
// ephemeral: STATE and EPHEMERAL on workers are tmpfs volumes, wiped on reboot,
// while control plane nodes keep disk-backed volumes.
//
// Run with a cluster created via `WITH_EPHEMERAL_WORKERS=true` and
// `INTEGRATION_TEST_RUN=misc.EphemeralWorkersSuite`.
type EphemeralWorkersSuite struct {
	base.K8sSuite

	ctx       context.Context //nolint:containedctx
	ctxCancel context.CancelFunc
}

// SuiteName implements base.NamedSuite.
func (suite *EphemeralWorkersSuite) SuiteName() string {
	return "misc.EphemeralWorkersSuite"
}

// SetupTest sets up the test context.
func (suite *EphemeralWorkersSuite) SetupTest() {
	if !suite.EphemeralWorkers {
		suite.T().Skip("skipping: cluster does not have ephemeral workers (-talos.ephemeral-workers)")
	}

	if len(suite.DiscoverNodeInternalIPsByType(suite.ctx, machine.TypeWorker)) == 0 {
		suite.T().Skip("skipping: cluster has no worker nodes")
	}

	suite.ctx, suite.ctxCancel = context.WithTimeout(context.Background(), 30*time.Minute)
}

// TearDownTest cancels the test context.
func (suite *EphemeralWorkersSuite) TearDownTest() {
	if suite.ctxCancel != nil {
		suite.ctxCancel()
	}
}

// TestWorkerVolumesAreMemory asserts that worker volumes are memory-backed while
// control plane volumes are disk-backed.
func (suite *EphemeralWorkersSuite) TestWorkerVolumesAreMemory() {
	for _, node := range suite.DiscoverNodeInternalIPsByType(suite.ctx, machine.TypeWorker) {
		nodeCtx := client.WithNode(suite.ctx, node)

		for _, id := range []string{constants.StatePartitionLabel, constants.EphemeralPartitionLabel} {
			vs, err := safe.StateGetByID[*block.VolumeStatus](nodeCtx, suite.Client.COSI, id)
			suite.Require().NoError(err, "worker %s volume %s", node, id)

			suite.Assert().Equal(block.VolumeTypeTmpfs.String(), vs.TypedSpec().Type.String(),
				"worker %s volume %s should be memory-backed", node, id)
			suite.Assert().Equal(block.VolumePhaseReady, vs.TypedSpec().Phase,
				"worker %s volume %s should be Ready", node, id)
		}
	}

	for _, node := range suite.DiscoverNodeInternalIPsByType(suite.ctx, machine.TypeControlPlane) {
		vs, err := safe.StateGetByID[*block.VolumeStatus](
			client.WithNode(suite.ctx, node), suite.Client.COSI, constants.EphemeralPartitionLabel)
		suite.Require().NoError(err, "controlplane %s volume %s", node, constants.EphemeralPartitionLabel)

		suite.Assert().NotEqual(block.VolumeTypeTmpfs.String(), vs.TypedSpec().Type.String(),
			"controlplane %s EPHEMERAL should be disk-backed", node)
	}
}

// TestWorkersInstalledToDisk asserts that the ephemeral workers are installed to disk and booted from it.
func (suite *EphemeralWorkersSuite) TestWorkersInstalledToDisk() {
	nodes := suite.DiscoverNodeInternalIPsByType(suite.ctx, machine.TypeWorker)
	suite.Require().NotEmpty(nodes)

	VerifyInstalledToDisk(suite.ctx, nodes, &suite.K8sSuite)
}

// TestWorkerDataWipedOnReboot writes a marker file under /var on a worker,
// reboots it and asserts the marker is gone while the node rejoins the cluster.
func (suite *EphemeralWorkersSuite) TestWorkerDataWipedOnReboot() {
	if !suite.Capabilities().SupportsReboot {
		suite.T().Skip("cluster doesn't support reboots")
	}

	workerIP := suite.RandomDiscoveredNodeInternalIP(machine.TypeWorker)

	writeVarMarker(suite.ctx, &suite.K8sSuite, workerIP)
	suite.Require().True(varMarkerExists(suite.ctx, &suite.K8sSuite, workerIP),
		"marker file %s was not written on worker %s", varMarkerName, workerIP)

	suite.AssertRebooted(
		suite.ctx, workerIP, func(nodeCtx context.Context) error {
			return base.IgnoreGRPCUnavailable(suite.Client.Reboot(nodeCtx))
		}, 10*time.Minute,
		suite.CleanupFailedPods,
	)

	// the node must rejoin Kubernetes and become Ready again
	waitForK8sNodeReady(suite.ctx, &suite.K8sSuite, workerIP)

	// ...and the marker file must be gone, proving /var was wiped
	suite.Require().False(varMarkerExists(suite.ctx, &suite.K8sSuite, workerIP),
		"marker file %s survived reboot on ephemeral worker %s", varMarkerName, workerIP)

	// tmpfs volumes must be back in Ready phase after re-acquiring config
	for _, id := range []string{constants.StatePartitionLabel, constants.EphemeralPartitionLabel} {
		vs, err := safe.StateGetByID[*block.VolumeStatus](
			client.WithNode(suite.ctx, workerIP), suite.Client.COSI, id)
		suite.Require().NoError(err, "worker %s volume %s", workerIP, id)

		suite.Assert().Equal(block.VolumePhaseReady, vs.TypedSpec().Phase,
			"worker %s volume %s should be Ready after reboot", workerIP, id)
	}
}

func init() {
	allSuites = append(allSuites, new(EphemeralWorkersSuite))
}
