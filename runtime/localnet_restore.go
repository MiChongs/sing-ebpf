//go:build with_ebpf && (linux || android)

package runtime

import (
	"encoding/binary"
	"errors"
	"hash/fnv"
	"net"
	"os"

	core "github.com/MiChongs/sing-ebpf/internal/core"
	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

// A runtime that enables an interface's route_localnet records the value to
// restore in its lease, which goes away with the process. After a panic,
// SIGKILL or the OOM killer nobody restores the setting, and the next runtime
// on the interface finds it enabled with no lease to inherit the value from, so
// it would never restore it either. route_localnet left enabled makes the
// interface accept packets for 127.0.0.0/8 from its network.
//
// The runtime that enables the setting therefore also records, in the kernel,
// that it has to go back to 0: an unreachable route in a table no rule points
// at, so it never takes part in routing. Its destination is the interface
// index and its metric a hash of the interface name, so a record left for an
// interface that was since removed or replaced is recognised and dropped. Like
// the redirect routes, the record outlives the process without a file, and
// ReclaimSharedRewriteLocalnet or the next claim of the interface acts on it
// once no live lease is left.
const (
	localnetRestoreTable                          = 2026
	localnetRestoreProtocol netlink.RouteProtocol = 85
)

func localnetRestoreName(interfaceName string) int {
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(interfaceName))
	return int(hash.Sum32())
}

func localnetRestoreDestination(interfaceIndex int) *net.IPNet {
	address := make(net.IP, net.IPv4len)
	binary.BigEndian.PutUint32(address, uint32(interfaceIndex))
	return &net.IPNet{IP: address, Mask: net.CIDRMask(32, 32)}
}

func localnetRestoreRoute(interfaceIndex int, interfaceName string) netlink.Route {
	return netlink.Route{
		Family:   unix.AF_INET,
		Dst:      localnetRestoreDestination(interfaceIndex),
		Table:    localnetRestoreTable,
		Type:     unix.RTN_UNREACHABLE,
		Protocol: localnetRestoreProtocol,
		Priority: localnetRestoreName(interfaceName),
	}
}

// listLocalnetRestores returns the records of every interface.
func listLocalnetRestores() ([]netlink.Route, error) {
	routes, err := core.ListRoutes(unix.AF_INET, localnetRestoreTable, localnetRestoreProtocol)
	if err != nil {
		return nil, E.Cause(err, "list route_localnet restore records")
	}
	return routes, nil
}

func localnetRestoreInterfaceIndex(route netlink.Route) (int, bool) {
	if route.Dst == nil || route.Type != unix.RTN_UNREACHABLE {
		return 0, false
	}
	address := route.Dst.IP.To4()
	if ones, bits := route.Dst.Mask.Size(); address == nil || ones != 32 || bits != 32 {
		return 0, false
	}
	return int(binary.BigEndian.Uint32(address)), true
}

// recordLocalnetRestore notes that route_localnet of interfaceName goes back
// to 0 once no runtime depends on it.
func recordLocalnetRestore(interfaceName string) error {
	link, err := netlink.LinkByName(interfaceName)
	if err != nil {
		return E.Cause(err, "find interface ", interfaceName)
	}
	route := localnetRestoreRoute(link.Attrs().Index, interfaceName)
	existing, err := core.ListRoutes(unix.AF_INET, localnetRestoreTable, 0)
	if err != nil {
		return E.Cause(err, "check route_localnet restore record for ", interfaceName)
	}
	for _, other := range existing {
		// Replacing would take over a route another program keeps in the table.
		if other.Protocol != localnetRestoreProtocol && other.Priority == route.Priority &&
			other.Dst != nil && other.Dst.String() == route.Dst.String() {
			return E.New("route_localnet restore record for ", interfaceName, " collides with a foreign route")
		}
	}
	if err = netlink.RouteReplace(&route); err != nil {
		return E.Cause(err, "record route_localnet restore for ", interfaceName)
	}
	return nil
}

// localnetRestoreRecorded reports whether a runtime that is gone left a
// record for interfaceName.
func localnetRestoreRecorded(interfaceName string) (bool, error) {
	link, err := netlink.LinkByName(interfaceName)
	if err != nil {
		return false, E.Cause(err, "find interface ", interfaceName)
	}
	routes, err := listLocalnetRestores()
	if err != nil {
		return false, err
	}
	for _, route := range routes {
		if index, loaded := localnetRestoreInterfaceIndex(route); loaded && index == link.Attrs().Index && route.Priority == localnetRestoreName(interfaceName) {
			return true, nil
		}
	}
	return false, nil
}

// forgetLocalnetRestore removes the record of interfaceName, if any.
func forgetLocalnetRestore(interfaceName string) error {
	link, err := netlink.LinkByName(interfaceName)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) {
			return nil
		}
		return E.Cause(err, "find interface ", interfaceName)
	}
	route := localnetRestoreRoute(link.Attrs().Index, interfaceName)
	return deleteLocalnetRestore(route)
}

func deleteLocalnetRestore(route netlink.Route) error {
	if err := netlink.RouteDel(&route); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
		return E.Cause(err, "remove route_localnet restore record")
	}
	return nil
}

// ReclaimSharedRewriteLocalnet restores route_localnet on every interface
// where a packet-rewrite runtime that is no longer alive enabled it, and drops
// records whose interface was removed or replaced. An interface a live runtime
// still holds a lease on is never touched, and nothing is restored when the
// leases cannot be listed.
func ReclaimSharedRewriteLocalnet() error {
	routes, err := listLocalnetRestores()
	if err != nil {
		return err
	}
	var errs []error
	for _, route := range routes {
		if err = reclaimLocalnetRestore(route); err != nil {
			errs = append(errs, err)
		}
	}
	return E.Errors(errs...)
}

func reclaimLocalnetRestore(route netlink.Route) error {
	index, loaded := localnetRestoreInterfaceIndex(route)
	if !loaded {
		// Not a record: another program uses the same table and protocol.
		return nil
	}
	link, err := netlink.LinkByIndex(index)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) || errors.Is(err, unix.ENODEV) {
			// The interface, and its setting, went away with it.
			return deleteLocalnetRestore(route)
		}
		return E.Cause(err, "find interface ", index)
	}
	name := link.Attrs().Name
	if route.Priority != localnetRestoreName(name) {
		// Another interface took the index; the record is not about it.
		return deleteLocalnetRestore(route)
	}
	key := tcSysctlLeaseKey(sharedRewriteLocalnetPath(name))
	mutex, err := lockTCSysctlLease(key)
	if err != nil {
		return err
	}
	defer mutex.Close()
	leases, listed := otherTCSysctlLeases(key, nil)
	if !listed || len(leases) != 0 {
		return nil
	}
	if err = restoreSharedRewriteLocalnet(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return deleteLocalnetRestore(route)
}
