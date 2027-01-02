package killswitch

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/sagernet/nftables"
	"github.com/sagernet/nftables/binaryutil"
	"github.com/sagernet/nftables/expr"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// The table belongs to the kernel: it stays when the process ends and is gone
// with the next start of the computer.
const tableName = "vpn4tv-kill-switch"

const cgroupRoot = "/sys/fs/cgroup"

// Enable puts the block up, in the place of an earlier one: the kernel takes
// both changes at once.
func Enable(options Options) error {
	connection, err := nftables.New()
	if err != nil {
		return err
	}
	group, level, err := ownGroup()
	if err != nil {
		return E.Cause(err, "find the service's own group of processes")
	}
	table := &nftables.Table{Name: tableName, Family: nftables.TableFamilyINet}
	// Deleting a table that is not there is an error, so it is made first.
	connection.AddTable(table)
	connection.DelTable(table)
	connection.AddTable(table)
	refuse := nftables.ChainPolicyDrop
	chain := connection.AddChain(&nftables.Chain{
		Name: "output", Table: table, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityFilter, Policy: &refuse,
	})
	accept := func(matches ...expr.Any) {
		connection.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: append(matches, &expr.Verdict{Kind: expr.VerdictAccept})})
	}
	throughInterface := func(name string) []expr.Any {
		return []expr.Any{
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: append([]byte(name), make([]byte, unix.IFNAMSIZ-len(name))...)},
		}
	}
	accept(throughInterface("lo")...)
	if options.TunnelName != "" && len(options.TunnelName) < unix.IFNAMSIZ {
		accept(throughInterface(options.TunnelName)...)
	}
	// What the daemon and its bridges send: they are one group of processes of
	// systemd, and no other program is in it.
	accept(
		&expr.Socket{Key: expr.SocketKeyCgroupv2, Level: level, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.NativeEndian.PutUint64(group)},
	)
	// Answers to who has come in from the local network, and the addresses of a
	// network itself (DHCP) are in the networks below.
	for _, address := range options.TunnelAddresses {
		accept(inNetwork(netip.PrefixFrom(address, address.BitLen()), false)...)
	}
	for _, prefix := range localNetworks {
		accept(inNetwork(prefix, true)...)
	}
	return connection.Flush()
}

// Disable takes the block away; there need not be one.
func Disable() error {
	connection, err := nftables.New()
	if err != nil {
		return err
	}
	connection.DelTable(&nftables.Table{Name: tableName, Family: nftables.TableFamilyINet})
	err = connection.Flush()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func inNetwork(prefix netip.Prefix, destination bool) []expr.Any {
	family, offset, length := byte(unix.NFPROTO_IPV4), uint32(12), uint32(4)
	if prefix.Addr().Is6() {
		family, offset, length = unix.NFPROTO_IPV6, 8, 16
	}
	if destination {
		offset += length
	}
	mask := make([]byte, length)
	for bit := range prefix.Bits() {
		mask[bit/8] |= 0x80 >> (bit % 8)
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: length, Mask: mask, Xor: make([]byte, length)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: prefix.Masked().Addr().AsSlice()},
	}
}

// ownGroup is the control group of this process: its number in the kernel and
// how deep it lies.
func ownGroup() (number uint64, level uint32, err error) {
	content, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return 0, 0, err
	}
	for line := range strings.Lines(string(content)) {
		// The one of the second version: «0::/system.slice/….service».
		path, found := strings.CutPrefix(strings.TrimSpace(line), "0::/")
		if !found || path == "" {
			continue
		}
		var status syscall.Stat_t
		err = syscall.Stat(filepath.Join(cgroupRoot, path), &status)
		if err != nil {
			return 0, 0, err
		}
		return status.Ino, uint32(strings.Count(path, "/") + 1), nil
	}
	return 0, 0, os.ErrNotExist
}
