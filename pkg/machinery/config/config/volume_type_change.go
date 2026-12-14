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
	"github.com/siderolabs/talos/pkg/machinery/resources/block"
)

// ValidateSystemVolumeTypeChange enforces "create-only" semantics for the volume type of the STATE and EPHEMERAL
// system volumes: once the volume is established (located on disk or mounted as tmpfs), switching it between
// a disk partition and tmpfs is rejected, as the volume is in use and its contents can't be carried over.
//
// The requested type is the type from the VolumeConfig document, or partition if the document is absent.
// If the volume is not established yet (e.g. during boot, before the volume manager has located it), there is
// nothing to conflict with, so the change is allowed.
func ValidateSystemVolumeTypeChange(ctx context.Context, st state.State, mode validation.RuntimeMode, volumeID string, requestedType block.VolumeType) error {
	if mode.InContainer() {
		// in container mode, STATE and EPHEMERAL are always directories, and the volume type is ignored.
		return nil
	}

	volumeStatus, err := safe.StateGetByID[*block.VolumeStatus](ctx, st, volumeID)
	if err != nil {
		if state.IsNotFoundError(err) {
			return nil
		}

		return err
	}

	if !volumeStatus.TypedSpec().IsEstablished() {
		return nil
	}

	currentIsTmpfs := volumeStatus.TypedSpec().Type == block.VolumeTypeTmpfs
	requestedIsTmpfs := requestedType == block.VolumeTypeTmpfs

	if currentIsTmpfs == requestedIsTmpfs {
		return nil
	}

	return fmt.Errorf(
		"the type of the %q system volume cannot be changed at runtime (current: %s, requested: %s)",
		volumeID, volumeStatus.TypedSpec().Type, requestedType,
	)
}
