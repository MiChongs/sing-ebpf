//go:build with_ebpf && linux && ebpf_integration

package runtime

import (
	"net"
	"os"
	"strings"
	"testing"

	core "github.com/MiChongs/sing-ebpf/internal/core"
	"github.com/sagernet/netlink"

	"golang.org/x/sys/unix"
)

// newLocalnetTestInterface creates a veth end with route_localnet disabled in
// the test's private namespace.
func newLocalnetTestInterface(t *testing.T, name string) {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name}, PeerName: name + "p"}); err != nil {
		t.Skipf("create a veth pair: %v", err)
	}
	if err := os.WriteFile(sharedRewriteLocalnetPath(name), []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readLocalnet(t *testing.T, name string) string {
	t.Helper()
	value, err := os.ReadFile(sharedRewriteLocalnetPath(name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(value))
}

func localnetRecordCount(t *testing.T) int {
	t.Helper()
	routes, err := listLocalnetRestores()
	if err != nil {
		t.Fatal(err)
	}
	return len(routes)
}

// crashLocalnetLease drops a lease the way the kernel does when its holder is
// killed: without restoring anything.
func crashLocalnetLease(t *testing.T, lease **core.InstanceLease) {
	t.Helper()
	if err := (*lease).Close(); err != nil {
		t.Fatal(err)
	}
	*lease = nil
}

func TestLocalnetRestoreSurvivesACrashAndIsReclaimed(t *testing.T) {
	enterTestNetworkNamespace(t)
	newLocalnetTestInterface(t, "sbln0")
	var lease *core.InstanceLease
	if err := claimSharedRewriteLocalnet("sbln0", &lease); err != nil {
		t.Fatal(err)
	}
	if value := readLocalnet(t, "sbln0"); value != "1" || localnetRecordCount(t) != 1 {
		t.Fatalf("after claim: route_localnet=%s records=%d, want 1 and 1", value, localnetRecordCount(t))
	}
	crashLocalnetLease(t, &lease)
	if value := readLocalnet(t, "sbln0"); value != "1" {
		t.Fatalf("a crash changed route_localnet to %s", value)
	}
	if err := ReclaimSharedRewriteLocalnet(); err != nil {
		t.Fatal(err)
	}
	if value := readLocalnet(t, "sbln0"); value != "0" || localnetRecordCount(t) != 0 {
		t.Fatalf("after reclaim: route_localnet=%s records=%d, want 0 and 0", value, localnetRecordCount(t))
	}
}

func TestLocalnetRestoreReclaimKeepsALiveLease(t *testing.T) {
	enterTestNetworkNamespace(t)
	newLocalnetTestInterface(t, "sbln0")
	var lease *core.InstanceLease
	if err := claimSharedRewriteLocalnet("sbln0", &lease); err != nil {
		t.Fatal(err)
	}
	if err := ReclaimSharedRewriteLocalnet(); err != nil {
		t.Fatal(err)
	}
	if value := readLocalnet(t, "sbln0"); value != "1" || localnetRecordCount(t) != 1 {
		t.Fatalf("reclaim under a live lease: route_localnet=%s records=%d, want 1 and 1", value, localnetRecordCount(t))
	}
	if err := releaseSharedRewriteLocalnet("sbln0", &lease); err != nil {
		t.Fatal(err)
	}
	if value := readLocalnet(t, "sbln0"); value != "0" || localnetRecordCount(t) != 0 {
		t.Fatalf("after release: route_localnet=%s records=%d, want 0 and 0", value, localnetRecordCount(t))
	}
}

// The next runtime on the interface takes over the crashed runtime's duty to
// restore the setting, instead of treating it as found enabled.
func TestLocalnetRestoreIsInheritedAfterACrash(t *testing.T) {
	enterTestNetworkNamespace(t)
	newLocalnetTestInterface(t, "sbln0")
	var crashed, next *core.InstanceLease
	if err := claimSharedRewriteLocalnet("sbln0", &crashed); err != nil {
		t.Fatal(err)
	}
	crashLocalnetLease(t, &crashed)
	if err := claimSharedRewriteLocalnet("sbln0", &next); err != nil {
		t.Fatal(err)
	}
	if next.Value() != "0" {
		t.Fatalf("restart lease carries %q, want the crashed runtime's 0", next.Value())
	}
	if err := releaseSharedRewriteLocalnet("sbln0", &next); err != nil {
		t.Fatal(err)
	}
	if value := readLocalnet(t, "sbln0"); value != "0" || localnetRecordCount(t) != 0 {
		t.Fatalf("after the restarted runtime left: route_localnet=%s records=%d, want 0 and 0", value, localnetRecordCount(t))
	}
}

// A setting found enabled, with no record, is someone else's and stays.
func TestLocalnetRestoreLeavesASettingFoundEnabled(t *testing.T) {
	enterTestNetworkNamespace(t)
	newLocalnetTestInterface(t, "sbln0")
	if err := os.WriteFile(sharedRewriteLocalnetPath("sbln0"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	var lease *core.InstanceLease
	if err := claimSharedRewriteLocalnet("sbln0", &lease); err != nil {
		t.Fatal(err)
	}
	if localnetRecordCount(t) != 0 {
		t.Fatal("a setting found enabled was recorded for restore")
	}
	crashLocalnetLease(t, &lease)
	if err := ReclaimSharedRewriteLocalnet(); err != nil {
		t.Fatal(err)
	}
	if value := readLocalnet(t, "sbln0"); value != "1" {
		t.Fatalf("reclaim changed a setting it never enabled to %s", value)
	}
}

// A record whose interface is gone, or whose index another interface took, is
// dropped without touching any setting.
func TestLocalnetRestoreDropsRecordsOfRemovedInterfaces(t *testing.T) {
	enterTestNetworkNamespace(t)
	newLocalnetTestInterface(t, "sbln0")
	var lease *core.InstanceLease
	if err := claimSharedRewriteLocalnet("sbln0", &lease); err != nil {
		t.Fatal(err)
	}
	crashLocalnetLease(t, &lease)
	link, err := netlink.LinkByName("sbln0")
	if err != nil {
		t.Fatal(err)
	}
	if err = netlink.LinkDel(link); err != nil {
		t.Fatal(err)
	}
	if err = ReclaimSharedRewriteLocalnet(); err != nil {
		t.Fatal(err)
	}
	if localnetRecordCount(t) != 0 {
		t.Fatal("record of a removed interface kept")
	}
}

// The table and protocol of the records are not reserved for sing-ebpf.
func TestLocalnetRestoreLeavesForeignRoutes(t *testing.T) {
	enterTestNetworkNamespace(t)
	newLocalnetTestInterface(t, "sbln0")
	link, err := netlink.LinkByName("sbln0")
	if err != nil {
		t.Fatal(err)
	}
	foreign := localnetRestoreRoute(link.Attrs().Index, "sbln0")
	foreign.Dst = &net.IPNet{IP: net.IPv4(198, 51, 100, 0).To4(), Mask: net.CIDRMask(24, 32)}
	if err = netlink.RouteAdd(&foreign); err != nil {
		t.Fatal(err)
	}
	collision := localnetRestoreRoute(link.Attrs().Index, "sbln0")
	collision.Protocol = unix.RTPROT_STATIC
	if err = netlink.RouteAdd(&collision); err != nil {
		t.Fatal(err)
	}
	if err = recordLocalnetRestore("sbln0"); err == nil {
		t.Fatal("a foreign route was replaced by a restore record")
	}
	if err = ReclaimSharedRewriteLocalnet(); err != nil {
		t.Fatal(err)
	}
	routes, err := core.ListRoutes(unix.AF_INET, localnetRestoreTable, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 2 {
		t.Fatalf("foreign routes after reclaim: %+v", routes)
	}
}
