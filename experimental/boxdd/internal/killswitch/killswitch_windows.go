//go:build windows && (amd64 || arm64)

package killswitch

import (
	"encoding/binary"
	"net/netip"
	"runtime"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/windows"
)

// The filters are static, not persistent: they stay when the process ends and
// are gone with the next start of Windows. They have keys of their own, so the
// next daemon finds and takes away those of the one before.
// The layouts are those of fwpmtypes.h and fwptypes.h for 64-bit Windows; as
// in golang.zx2c4.com/wireguard/windows/tunnel/firewall (MIT).

var (
	providerKey = windows.GUID{Data1: 0x7b0f4d1e, Data2: 0x5c1a, Data3: 0x4f0e, Data4: [8]byte{0x9d, 0x3b, 0x56, 0x50, 0x4e, 0x34, 0x54, 0x56}}
	sublayerKey = windows.GUID{Data1: 0x7b0f4d1f, Data2: 0x5c1a, Data3: 0x4f0e, Data4: [8]byte{0x9d, 0x3b, 0x56, 0x50, 0x4e, 0x34, 0x54, 0x56}}
	// The filters are numbered from it.
	filterKey = windows.GUID{Data1: 0x7b0f4e00, Data2: 0x5c1a, Data3: 0x4f0e, Data4: [8]byte{0x9d, 0x3b, 0x56, 0x50, 0x4e, 0x34, 0x54, 0x56}}
)

// maxFilters is more than are ever made.
const maxFilters = 256

var (
	layerConnect4 = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	layerAccept4  = windows.GUID{Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273, Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}}
	layerConnect6 = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	layerAccept6  = windows.GUID{Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672, Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}}

	conditionProgram = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	conditionLocal   = windows.GUID{Data1: 0xd9ee00de, Data2: 0xc1ef, Data3: 0x4617, Data4: [8]byte{0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57}}
	conditionRemote  = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	conditionFlags   = windows.GUID{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}
)

const (
	actionBlock  = 0x1001
	actionPermit = 0x1002

	matchEqual       = 0
	matchFlagsAllSet = 6

	typeUint8      = 1
	typeUint32     = 3
	typeByteBlob   = 12
	typeV4AddrMask = 0x100
	typeV6AddrMask = 0x101

	flagIsLoopback = 1

	authWinNT = 10

	errFilterNotFound   = windows.Errno(0x80320003)
	errSublayerNotFound = windows.Errno(0x80320007)
	errProviderNotFound = windows.Errno(0x80320005)
)

type byteBlob struct {
	size uint32
	data *byte
}

type displayData struct {
	name        *uint16
	description *uint16
}

type value struct {
	kind  uint32
	value uintptr
}

type condition struct {
	field windows.GUID
	match uint32
	value value
}

type provider struct {
	key         windows.GUID
	display     displayData
	flags       uint32
	data        byteBlob
	serviceName *uint16
}

type sublayer struct {
	key      windows.GUID
	display  displayData
	flags    uint32
	provider *windows.GUID
	data     byteBlob
	weight   uint16
}

type filter struct {
	key             windows.GUID
	display         displayData
	flags           uint32
	provider        *windows.GUID
	providerData    byteBlob
	layer           windows.GUID
	sublayer        windows.GUID
	weight          value
	conditionCount  uint32
	conditions      *condition
	action          uint32
	actionType      windows.GUID
	_               [4]byte
	providerContext windows.GUID
	reserved        *windows.GUID
	id              uint64
	effectiveWeight value
}

type addrMask4 struct {
	address uint32
	mask    uint32
}

type addrMask6 struct {
	address [16]byte
	length  uint8
}

var (
	library             = windows.NewLazySystemDLL("fwpuclnt.dll")
	procEngineOpen      = library.NewProc("FwpmEngineOpen0")
	procEngineClose     = library.NewProc("FwpmEngineClose0")
	procBegin           = library.NewProc("FwpmTransactionBegin0")
	procCommit          = library.NewProc("FwpmTransactionCommit0")
	procAbort           = library.NewProc("FwpmTransactionAbort0")
	procProviderAdd     = library.NewProc("FwpmProviderAdd0")
	procProviderDelete  = library.NewProc("FwpmProviderDeleteByKey0")
	procSublayerAdd     = library.NewProc("FwpmSubLayerAdd0")
	procSublayerDelete  = library.NewProc("FwpmSubLayerDeleteByKey0")
	procFilterAdd       = library.NewProc("FwpmFilterAdd0")
	procFilterDelete    = library.NewProc("FwpmFilterDeleteByKey0")
	procProgramFromFile = library.NewProc("FwpmGetAppIdFromFileName0")
	procFreeMemory      = library.NewProc("FwpmFreeMemory0")
)

// The pointers among the arguments stay where they are until the call is over.
//
//go:uintptrescapes
func call(proc *windows.LazyProc, arguments ...uintptr) error {
	err := proc.Find()
	if err != nil {
		return err
	}
	code, _, _ := proc.Call(arguments...)
	if code != 0 {
		return windows.Errno(code)
	}
	return nil
}

// Enable puts the block up, in the place of an earlier one: between the two
// nothing passes.
func Enable(options Options) error {
	return inTransaction(func(engine uintptr) error {
		err := remove(engine)
		if err != nil {
			return err
		}
		return install(engine, options)
	})
}

// Disable takes the block away; there need not be one.
func Disable() error {
	return inTransaction(remove)
}

func inTransaction(work func(engine uintptr) error) error {
	var engine uintptr
	err := call(procEngineOpen, 0, authWinNT, 0, 0, uintptr(unsafe.Pointer(&engine)))
	if err != nil {
		return E.Cause(err, "open the filtering engine")
	}
	defer call(procEngineClose, engine)
	err = call(procBegin, engine, 0)
	if err != nil {
		return E.Cause(err, "begin")
	}
	err = work(engine)
	if err != nil {
		_ = call(procAbort, engine)
		return err
	}
	err = call(procCommit, engine)
	if err != nil {
		return E.Cause(err, "commit")
	}
	return nil
}

func numberedKey(number int) windows.GUID {
	key := filterKey
	key.Data1 += uint32(number)
	return key
}

func remove(engine uintptr) error {
	for number := range maxFilters {
		key := numberedKey(number)
		err := call(procFilterDelete, engine, uintptr(unsafe.Pointer(&key)))
		// They are numbered in a row.
		if err == errFilterNotFound {
			break
		}
		if err != nil {
			return E.Cause(err, "remove filter ", number)
		}
	}
	err := call(procSublayerDelete, engine, uintptr(unsafe.Pointer(&sublayerKey)))
	if err != nil && err != errSublayerNotFound {
		return E.Cause(err, "remove the sublayer")
	}
	err = call(procProviderDelete, engine, uintptr(unsafe.Pointer(&providerKey)))
	if err != nil && err != errProviderNotFound {
		return E.Cause(err, "remove the provider")
	}
	return nil
}

func describe(name string, description string) displayData {
	return displayData{windows.StringToUTF16Ptr(name), windows.StringToUTF16Ptr(description)}
}

func install(engine uintptr, options Options) error {
	err := call(procProviderAdd, engine, uintptr(unsafe.Pointer(&provider{key: providerKey, display: describe("VPN4TV", "No internet past the VPN")})), 0)
	if err != nil {
		return E.Cause(err, "add the provider")
	}
	err = call(procSublayerAdd, engine, uintptr(unsafe.Pointer(&sublayer{
		key: sublayerKey, display: describe("VPN4TV", "No internet past the VPN"), provider: &providerKey, weight: 0xffff,
	})), 0)
	if err != nil {
		return E.Cause(err, "add the sublayer")
	}
	// What the conditions point to only by number is not seen by the collector.
	var pinned runtime.Pinner
	defer pinned.Unpin()
	number := 0
	add := func(name string, weight uint8, action uint32, layer windows.GUID, conditions ...condition) error {
		entry := filter{
			key: numberedKey(number), display: describe("VPN4TV: "+name, ""), provider: &providerKey, layer: layer, sublayer: sublayerKey,
			weight: value{typeUint8, uintptr(weight)}, conditionCount: uint32(len(conditions)), action: action,
		}
		if len(conditions) > 0 {
			entry.conditions = &conditions[0]
		}
		number++
		err := call(procFilterAdd, engine, uintptr(unsafe.Pointer(&entry)), 0, 0)
		if err != nil {
			return E.Cause(err, "add the filter: ", name)
		}
		return nil
	}
	permit := func(name string, layers []windows.GUID, conditions ...condition) error {
		for _, layer := range layers {
			err := add(name, 10, actionPermit, layer, conditions...)
			if err != nil {
				return err
			}
		}
		return nil
	}
	over4, over6 := []windows.GUID{layerConnect4, layerAccept4}, []windows.GUID{layerConnect6, layerAccept6}
	all := append(append([]windows.GUID{}, over4...), over6...)
	for _, program := range options.Programs {
		identifier, err := programIdentifier(program)
		if err != nil {
			return E.Cause(err, program)
		}
		err = permit("the VPN itself", all, condition{conditionProgram, matchEqual, value{typeByteBlob, uintptr(unsafe.Pointer(identifier))}})
		call(procFreeMemory, uintptr(unsafe.Pointer(&identifier)))
		if err != nil {
			return err
		}
	}
	err = permit("this computer", all, condition{conditionFlags, matchFlagsAllSet, value{typeUint32, flagIsLoopback}})
	if err != nil {
		return err
	}
	network := func(name string, field windows.GUID, prefix netip.Prefix) error {
		if prefix.Addr().Is4() {
			address := prefix.Addr().As4()
			mask := &addrMask4{binary.BigEndian.Uint32(address[:]), ^uint32(0) << (32 - prefix.Bits())}
			pinned.Pin(mask)
			return permit(name, over4, condition{field, matchEqual, value{typeV4AddrMask, uintptr(unsafe.Pointer(mask))}})
		}
		mask := &addrMask6{prefix.Addr().As16(), uint8(prefix.Bits())}
		pinned.Pin(mask)
		return permit(name, over6, condition{field, matchEqual, value{typeV6AddrMask, uintptr(unsafe.Pointer(mask))}})
	}
	for _, address := range options.TunnelAddresses {
		err = network("through the tunnel", conditionLocal, netip.PrefixFrom(address, address.BitLen()))
		if err != nil {
			return err
		}
	}
	for _, prefix := range localNetworks {
		err = network("the local network", conditionRemote, prefix)
		if err != nil {
			return err
		}
	}
	for _, layer := range all {
		err = add("everything else", 0, actionBlock, layer)
		if err != nil {
			return err
		}
	}
	return nil
}

func programIdentifier(path string) (*byteBlob, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var identifier *byteBlob
	err = call(procProgramFromFile, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&identifier)))
	return identifier, err
}
