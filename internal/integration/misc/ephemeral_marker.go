// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

//go:build integration_api && integration_k8s

package misc

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/siderolabs/talos/internal/integration/base"
)

const (
	// hostVarMount is where the host /var is mounted in the marker pods.
	hostVarMount = "/host-var"

	// varMarkerName is the name of the marker file under /var used to check that /var is wiped on reboot.
	varMarkerName = "ephemeral-marker-integration"
)

// writeVarMarker creates the marker file under /var of the node using a privileged pod.
func writeVarMarker(ctx context.Context, suite *base.K8sSuite, nodeIP string) {
	execInVarPod(ctx, suite, nodeIP, "ephemeral-marker-write", fmt.Sprintf("echo %s > %s", nodeIP, filepath.Join(hostVarMount, varMarkerName)))
}

// varMarkerExists checks whether the marker file exists under /var of the node using a privileged pod.
func varMarkerExists(ctx context.Context, suite *base.K8sSuite, nodeIP string) bool {
	stdout := execInVarPod(ctx, suite, nodeIP, "ephemeral-marker-check",
		fmt.Sprintf("test -e %s && echo present || echo absent", filepath.Join(hostVarMount, varMarkerName)))

	return strings.TrimSpace(stdout) == "present"
}

// execInVarPod runs the command in a privileged pod on the node with the host /var mounted at hostVarMount.
func execInVarPod(ctx context.Context, suite *base.K8sSuite, nodeIP, podName, command string) string {
	k8sNode, err := suite.GetK8sNodeByInternalIP(ctx, nodeIP)
	suite.Require().NoError(err, "failed to find Kubernetes node for IP %s", nodeIP)

	podDef, err := suite.NewPrivilegedPod(podName)
	suite.Require().NoError(err)

	podDef = podDef.WithNodeName(k8sNode.Name).WithHostVolumeMount("/var", hostVarMount)

	suite.Require().NoError(podDef.Create(ctx, 3*time.Minute))

	defer podDef.Delete(context.Background()) //nolint:errcheck

	stdout, _, err := podDef.Exec(ctx, command)
	suite.Require().NoError(err)

	return stdout
}

// waitForK8sNodeReady waits for the Kubernetes node with the given internal IP to become Ready.
func waitForK8sNodeReady(ctx context.Context, suite *base.K8sSuite, nodeIP string) {
	k8sNode, err := suite.GetK8sNodeByInternalIP(ctx, nodeIP)
	suite.Require().NoError(err, "failed to find Kubernetes node for IP %s", nodeIP)

	err = suite.WaitForK8sNodeReadinessStatus(ctx, k8sNode.Name, func(status corev1.ConditionStatus) bool {
		return status == corev1.ConditionTrue
	})
	suite.Require().NoError(err, "node %s (%s) did not become Ready", k8sNode.Name, nodeIP)
}
