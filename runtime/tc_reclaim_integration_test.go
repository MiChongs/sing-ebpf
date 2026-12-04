//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"slices"
	"strconv"
	"testing"

	core "github.com/MiChongs/sing-ebpf/internal/core"
	"github.com/sagernet/netlink"
)

// TestReclaimTCFiltersRemovesOnlyDeadSlots covers a supervisor reclaiming after
// a runtime exited without closing: the filters of every slot whose holder is
// gone are removed, while a live runtime's filters stay.
func TestReclaimTCFiltersRemovesOnlyDeadSlots(t *testing.T) {
	enterTestNetworkNamespace(t)
	self, peer := createTestVethPair(t, "sbdead0", "sbdead1")
	if err := ensureTCClsact(self); err != nil {
		t.Fatal(err)
	}
	if err := ensureTCClsact(peer); err != nil {
		t.Fatal(err)
	}
	program := newPassThroughTCProgram(t, "sb_test_dead")
	plant := func(device netlink.Link, identity tcFilterIdentity) {
		if _, err := attachTCFilter(device, netlink.HANDLE_MIN_INGRESS, program.FD(), identity.name, identity.handle, 1); err != nil {
			t.Fatalf("plant %s: %v", identity.name, err)
		}
	}
	slot0 := tcSlotFilter(0, 0, tcFilterRoleShared)
	slot1 := tcSlotFilter(1, 0, tcFilterRoleShared)
	slot2 := tcSlotFilter(2, 1, tcFilterRoleRewriteIngress)
	plant(self, slot0)
	plant(self, slot1)
	plant(self, slot2)
	plant(peer, slot1)

	// A live runtime holds slot 0 on self.
	live, err := core.AcquireInstanceSlot(func(slot int) string {
		return core.InstanceSlotName("@sing-ebpf-tc-"+strconv.Itoa(self.Attrs().Index), slot)
	})
	if err != nil || live.Index() != 0 {
		t.Fatalf("hold slot 0 for a live runtime: slot=%d err=%v", live.Index(), err)
	}
	t.Cleanup(func() { _ = live.Close() })

	if err = ReclaimTCFilters(); err != nil {
		t.Fatal(err)
	}
	if got, want := bpfFilterNames(t, self, netlink.HANDLE_MIN_INGRESS), []string{slot0.name}; !slices.Equal(got, want) {
		t.Fatalf("filters on %s = %v, want %v", self.Attrs().Name, got, want)
	}
	if got := bpfFilterNames(t, peer, netlink.HANDLE_MIN_INGRESS); len(got) != 0 {
		t.Fatalf("filters on %s = %v, want none", peer.Attrs().Name, got)
	}
	// The reclaimed slots are released again.
	next, err := core.AcquireInstanceSlot(func(slot int) string {
		return core.InstanceSlotName("@sing-ebpf-tc-"+strconv.Itoa(self.Attrs().Index), slot)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = next.Close() })
	if next.Index() != 1 {
		t.Fatalf("acquired slot %d after reclaim, want 1", next.Index())
	}
}
