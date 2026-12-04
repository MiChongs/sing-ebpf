//go:build with_ebpf && (linux || android)

package core

import (
	"slices"
	"testing"
)

func TestAcquireDeadInstanceSlotsSkipsLiveHolders(t *testing.T) {
	base := testInstanceName("dead")
	name := func(slot int) string { return InstanceSlotName(base, slot) }
	var live []*InstanceSlot
	t.Cleanup(func() { _ = CloseInstanceSlots(live) })
	for range 3 {
		slot, err := AcquireInstanceSlot(name)
		if err != nil {
			t.Fatal(err)
		}
		live = append(live, slot)
	}
	// Slot 1's holder exits.
	if err := live[1].Close(); err != nil {
		t.Fatal(err)
	}
	dead, err := AcquireDeadInstanceSlots(name)
	if err != nil {
		t.Fatal(err)
	}
	indexes := make([]int, 0, len(dead))
	for _, slot := range dead {
		indexes = append(indexes, slot.Index())
	}
	want := []int{1}
	for slot := 3; slot < MaxInstanceSlots; slot++ {
		want = append(want, slot)
	}
	if !slices.Equal(indexes, want) {
		t.Fatalf("dead slots = %v, want %v", indexes, want)
	}
	// While they are held, a starting instance cannot take them.
	if _, err = AcquireInstanceSlot(name); err == nil {
		t.Fatal("a starting instance took a slot that is being reclaimed")
	}
	if err = CloseInstanceSlots(dead); err != nil {
		t.Fatal(err)
	}
	slot, err := AcquireInstanceSlot(name)
	if err != nil {
		t.Fatal(err)
	}
	live = append(live, slot)
	if slot.Index() != 1 {
		t.Fatalf("acquired slot %d after reclaim, want 1", slot.Index())
	}
}
