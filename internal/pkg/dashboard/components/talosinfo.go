// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package components

import (
	"fmt"

	"github.com/rivo/tview"
	"github.com/siderolabs/gen/optional"

	"github.com/siderolabs/talos/internal/pkg/dashboard/resourcedata"
	"github.com/siderolabs/talos/pkg/machinery/constants"
	"github.com/siderolabs/talos/pkg/machinery/resources/block"
	"github.com/siderolabs/talos/pkg/machinery/resources/cluster"
	"github.com/siderolabs/talos/pkg/machinery/resources/hardware"
	"github.com/siderolabs/talos/pkg/machinery/resources/runtime"
	"github.com/siderolabs/talos/pkg/machinery/resources/siderolink"
)

type talosInfoData struct {
	uuid            string
	clusterName     string
	siderolink      string
	stage           string
	ready           string
	numMachinesText string
	secureBootState string

	// types of the STATE and EPHEMERAL volumes, if known
	stateVolumeType     optional.Optional[block.VolumeType]
	ephemeralVolumeType optional.Optional[block.VolumeType]

	machineIDSet map[string]struct{}
}

// TalosInfo represents the Talos info widget.
type TalosInfo struct {
	tview.TextView

	selectedNode string
	nodeMap      map[string]*talosInfoData
}

// NewTalosInfo initializes TalosInfo.
func NewTalosInfo() *TalosInfo {
	widget := &TalosInfo{
		TextView: *tview.NewTextView(),
		nodeMap:  make(map[string]*talosInfoData),
	}

	widget.SetDynamicColors(true).
		SetText(noData).
		SetBorderPadding(1, 0, 1, 0)

	return widget
}

// OnNodeSelect implements the NodeSelectListener interface.
func (widget *TalosInfo) OnNodeSelect(node string) {
	if node != widget.selectedNode {
		widget.selectedNode = node

		widget.redraw()
	}
}

// OnResourceDataChange implements the ResourceDataListener interface.
func (widget *TalosInfo) OnResourceDataChange(data resourcedata.Data) {
	widget.updateNodeData(data)

	if data.Node == widget.selectedNode {
		widget.redraw()
	}
}

//nolint:gocyclo
func (widget *TalosInfo) updateNodeData(data resourcedata.Data) {
	nodeData := widget.getOrCreateNodeData(data.Node)

	switch res := data.Resource.(type) {
	case *hardware.SystemInformation:
		if data.Deleted {
			nodeData.uuid = notAvailable
		} else {
			nodeData.uuid = tview.Escape(res.TypedSpec().UUID)
		}
	case *cluster.Info:
		clusterName := res.TypedSpec().ClusterName
		if data.Deleted || clusterName == "" {
			nodeData.clusterName = notAvailable
		} else {
			nodeData.clusterName = tview.Escape(clusterName)
		}
	case *siderolink.Status:
		if data.Deleted {
			nodeData.siderolink = notAvailable
		} else {
			nodeData.siderolink = FormatText(res.TypedSpec().Host, res.TypedSpec().Connected)
		}
	case *runtime.MachineStatus:
		if data.Deleted {
			nodeData.stage = notAvailable
			nodeData.ready = notAvailable
		} else {
			nodeData.stage = FormatStatus(res.TypedSpec().Stage.String())
			nodeData.ready = FormatStatus(res.TypedSpec().Status.Ready)
		}
	case *runtime.SecurityState:
		if data.Deleted {
			nodeData.secureBootState = notAvailable
		} else {
			nodeData.secureBootState = FormatStatus(res.TypedSpec().SecureBoot)
		}
	case *cluster.Member:
		if data.Deleted {
			delete(nodeData.machineIDSet, res.Metadata().ID())
		} else {
			nodeData.machineIDSet[res.Metadata().ID()] = struct{}{}
		}

		suffix := ""
		if len(nodeData.machineIDSet) != 1 {
			suffix = "s"
		}

		nodeData.numMachinesText = fmt.Sprintf("(%d machine%s)", len(nodeData.machineIDSet), suffix)
	case *block.VolumeStatus:
		volumeType := optional.Some(res.TypedSpec().Type)
		if data.Deleted {
			volumeType = optional.None[block.VolumeType]()
		}

		switch res.Metadata().ID() {
		case constants.StatePartitionLabel:
			nodeData.stateVolumeType = volumeType
		case constants.EphemeralPartitionLabel:
			nodeData.ephemeralVolumeType = volumeType
		}
	}
}

// ephemeralMode describes which of the STATE and EPHEMERAL volumes are in memory.
func (d *talosInfoData) ephemeralMode() string {
	stateType, stateOk := d.stateVolumeType.Get()
	ephemeralType, ephemeralOk := d.ephemeralVolumeType.Get()

	if !stateOk || !ephemeralOk {
		return notAvailable
	}

	stateInMemory := stateType == block.VolumeTypeTmpfs
	ephemeralInMemory := ephemeralType == block.VolumeTypeTmpfs

	switch {
	case stateInMemory && ephemeralInMemory:
		return "yes (STATE + EPHEMERAL on tmpfs)"
	case stateInMemory:
		return "STATE only (tmpfs)"
	case ephemeralInMemory:
		return "EPHEMERAL only (tmpfs)"
	default:
		return "no"
	}
}

func (widget *TalosInfo) getOrCreateNodeData(node string) *talosInfoData {
	nodeData, ok := widget.nodeMap[node]
	if !ok {
		nodeData = &talosInfoData{
			uuid:            notAvailable,
			clusterName:     notAvailable,
			siderolink:      notAvailable,
			stage:           notAvailable,
			ready:           notAvailable,
			numMachinesText: notAvailable,
			secureBootState: notAvailable,
			machineIDSet:    make(map[string]struct{}),
		}

		widget.nodeMap[node] = nodeData
	}

	return nodeData
}

func (widget *TalosInfo) redraw() {
	data := widget.getOrCreateNodeData(widget.selectedNode)

	fields := fieldGroup{
		fields: []field{
			{
				Name:  "UUID",
				Value: data.uuid,
			},
			{
				Name:  "CLUSTER",
				Value: data.clusterName + " " + data.numMachinesText,
			},
			{
				Name:  "SIDEROLINK",
				Value: data.siderolink,
			},
			{
				Name:  "STAGE",
				Value: data.stage,
			},
			{
				Name:  "READY",
				Value: data.ready,
			},
			{
				Name:  "SECUREBOOT",
				Value: data.secureBootState,
			},
			{
				Name:  "EPHEMERAL",
				Value: data.ephemeralMode(),
			},
		},
	}

	widget.SetText(fields.String())
}
