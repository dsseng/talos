// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package config

import (
	"context"
	"fmt"

	"github.com/cosi-project/runtime/pkg/safe"
	"github.com/cosi-project/runtime/pkg/state"

	"github.com/siderolabs/talos/pkg/machinery/config/validation"
	"github.com/siderolabs/talos/pkg/machinery/constants"
	"github.com/siderolabs/talos/pkg/machinery/resources/block"
)

// TypeLockedSystemVolumeNames are the system volumes with a "create-only" volume type:
// STATE and EPHEMERAL (disk partition or tmpfs) and the promotable system volumes (directory or dedicated partition).
var TypeLockedSystemVolumeNames = append([]string{constants.StatePartitionLabel, constants.EphemeralPartitionLabel}, PromotableSystemVolumeNames...)

// DefaultSystemVolumeType returns the type of a type-locked system volume without a VolumeConfig document.
func DefaultSystemVolumeType(volumeID string) block.VolumeType {
	switch volumeID {
	case constants.StatePartitionLabel, constants.EphemeralPartitionLabel:
		return block.VolumeTypePartition
	default:
		return block.VolumeTypeDirectory
	}
}

// ValidateSystemVolumeTypeChange enforces "create-only" semantics for the volume type of a type-locked system volume
// (see TypeLockedSystemVolumeNames): once the volume is established (located, provisioned or mounted), changing its type
// is rejected, as the volume is in use and its contents can't be carried over.
//
// If the volume is not established yet (cluster creation or boot, before the volume manager has located it),
// there is nothing to conflict with, so the change is allowed.
func ValidateSystemVolumeTypeChange(ctx context.Context, st state.State, mode validation.RuntimeMode, volumeID string, requestedType block.VolumeType) error {
	if mode.InContainer() {
		// in container mode, the system volumes are always directories, and the requested type is ignored.
		return nil
	}

	volumeStatus, err := safe.StateGetByID[*block.VolumeStatus](ctx, st, volumeID)
	if err != nil {
		if state.IsNotFoundError(err) {
			return nil
		}

		return err
	}

	if !volumeStatus.TypedSpec().IsEstablished() || volumeStatus.TypedSpec().Type == requestedType {
		return nil
	}

	return fmt.Errorf(
		"the type of the %q system volume cannot be changed after creation (current: %s, requested: %s)",
		volumeID, volumeStatus.TypedSpec().Type, requestedType,
	)
}
