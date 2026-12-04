//go:build with_ebpf && (linux || android)

package runtime

import (
	"strconv"

	core "github.com/MiChongs/sing-ebpf/internal/core"
	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"
)

// ReclaimTCFilters removes, from every interface of the network namespace, the
// clsact filters that TC runtimes which are no longer alive left behind.
//
// TCX attachments are links and go away with their owner, but the clsact
// fallback installs ordinary filters that outlive the process. A runtime that
// exits without closing, after a panic, SIGKILL or the OOM killer, leaves them
// steering the interface's traffic into a data plane nobody serves. Starting a
// runtime on the interface reclaims them; this lets a supervisor do it as soon
// as the owner is gone, without knowing which interfaces it used.
//
// Each interface slot whose holder has exited is held while its filters are
// removed, which is the proof PrepareTC relies on as well, so live runtimes and
// the filters they own are never touched.
func ReclaimTCFilters() error {
	links, err := netlink.LinkList()
	if err != nil {
		return E.Cause(err, "list interfaces")
	}
	var errs []error
	for _, device := range links {
		index := device.Attrs().Index
		if err = reclaimTCInterfaceFilters(index); err != nil {
			errs = append(errs, E.Cause(err, "reclaim stale TC filters on interface ", device.Attrs().Name))
		}
	}
	return E.Errors(errs...)
}

func reclaimTCInterfaceFilters(interfaceIndex int) error {
	slots, err := core.AcquireDeadInstanceSlots(func(slot int) string {
		return core.InstanceSlotName("@sing-ebpf-tc-"+strconv.Itoa(interfaceIndex), slot)
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, slot := range slots {
		if err = reclaimTCSlotFilters(interfaceIndex, slot.Index()); err != nil {
			errs = append(errs, err)
		}
	}
	return E.Errors(append(errs, core.CloseInstanceSlots(slots))...)
}
