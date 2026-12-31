package main

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
)

// VPN4TV: Windows Firewall lets the connections of the tunnel reach the daemon only
// by a rule. sing-tun adds one itself (fixWindowsFirewall): for the daemon's program,
// any port and any address, in every network profile, and nobody removes it, not even
// the uninstaller. It leaves a rule with the same name alone, so the daemon puts its
// own there first, for the addresses of the tunnel only, and takes it back when the
// tunnel stops and when the service is uninstalled.

const (
	firewallProtocolTCP      = 6
	firewallDirectionInbound = 1
	firewallActionAllow      = 1
	firewallProfilesAll      = 0x7FFFFFFF

	comAlreadyInitialized = 1 // S_FALSE
)

// tunnelFirewallRuleName is the name sing-tun gives its rule and looks for.
func tunnelFirewallRuleName(executablePath string) string {
	return "sing-tun (" + executablePath + ")"
}

// tunnelExecutablePath is the path sing-tun builds the name from.
func tunnelExecutablePath() (string, error) {
	return filepath.Abs(os.Args[0])
}

func openTunnelFirewall(configContent string) {
	addresses := tunLocalAddresses(configContent)
	if len(addresses) == 0 {
		return
	}
	executablePath, err := tunnelExecutablePath()
	if err == nil {
		err = withFirewallRules(func(rules *ole.IDispatch) error {
			ruleName := tunnelFirewallRuleName(executablePath)
			removeFirewallRule(rules, ruleName)
			return addTunnelFirewallRule(rules, ruleName, executablePath, addresses)
		})
	}
	if err != nil {
		// sing-tun adds its own rule then, as before.
		log.Warn(E.Cause(err, "add the firewall rule of the tunnel"))
	}
}

func closeTunnelFirewall() {
	executablePath, err := tunnelExecutablePath()
	if err != nil {
		return
	}
	removeTunnelFirewallRules(executablePath)
}

func removeTunnelFirewallRules(executablePaths ...string) {
	err := withFirewallRules(func(rules *ole.IDispatch) error {
		for _, executablePath := range executablePaths {
			removeFirewallRule(rules, tunnelFirewallRuleName(executablePath))
		}
		return nil
	})
	if err != nil {
		log.Warn(E.Cause(err, "remove the firewall rule of the tunnel"))
	}
}

func withFirewallRules(action func(rules *ole.IDispatch) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED)
	if err != nil {
		oleError, isOLEError := err.(*ole.OleError)
		if !isOLEError || oleError.Code() != comAlreadyInitialized {
			return E.Cause(err, "initialize COM")
		}
	}
	defer ole.CoUninitialize()
	unknown, err := oleutil.CreateObject("HNetCfg.FwPolicy2")
	if err != nil {
		return E.Cause(err, "open the firewall policy")
	}
	defer unknown.Release()
	policy, err := unknown.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return E.Cause(err, "query the firewall policy")
	}
	defer policy.Release()
	property, err := oleutil.GetProperty(policy, "Rules")
	if err != nil {
		return E.Cause(err, "read the firewall rules")
	}
	defer property.Clear()
	return action(property.ToIDispatch())
}

// removeFirewallRule says nothing about a rule that is not there: Windows answers
// the same whether it was or not.
func removeFirewallRule(rules *ole.IDispatch, ruleName string) {
	result, err := oleutil.CallMethod(rules, "Remove", ruleName)
	if err == nil {
		_ = result.Clear()
	}
}

func addTunnelFirewallRule(rules *ole.IDispatch, ruleName string, executablePath string, addresses []netip.Addr) error {
	unknown, err := oleutil.CreateObject("HNetCfg.FWRule")
	if err != nil {
		return E.Cause(err, "create the rule")
	}
	defer unknown.Release()
	rule, err := unknown.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return E.Cause(err, "query the rule")
	}
	defer rule.Release()
	localAddresses := make([]string, 0, len(addresses))
	for _, address := range addresses {
		localAddresses = append(localAddresses, address.String())
	}
	for _, property := range []struct {
		name  string
		value any
	}{
		{"Name", ruleName},
		{"Description", "Connections of the VPN tunnel on this computer. VPN4TV removes this rule when the VPN is turned off."},
		{"ApplicationName", executablePath},
		{"Protocol", firewallProtocolTCP},
		{"LocalAddresses", strings.Join(localAddresses, ",")},
		{"Direction", firewallDirectionInbound},
		{"Action", firewallActionAllow},
		{"Profiles", firewallProfilesAll},
		{"Enabled", true},
	} {
		_, err = oleutil.PutProperty(rule, property.name, property.value)
		if err != nil {
			return E.Cause(err, "set ", property.name)
		}
	}
	_, err = oleutil.CallMethod(rules, "Add", rule)
	if err != nil {
		return E.Cause(err, "add the rule")
	}
	return nil
}

// netDeviceClass is the class of network adapters.
const netDeviceClass = "{4D36E972-E325-11CE-BFC1-08002BE10318}"

// removeWintunDriver takes the network driver of the tunnel out of the driver store.
// Windows refuses while a network adapter of another program uses it, and a program
// that needs the driver later installs it again by itself.
func removeWintunDriver() error {
	err := removeAbsentWintunAdapters()
	if err != nil {
		log.Warn(E.Cause(err, "forget the adapters of the tunnel"))
	}
	windowsDirectory, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return E.Cause(err, "locate the Windows directory")
	}
	driverFiles, err := filepath.Glob(filepath.Join(windowsDirectory, "INF", "oem*.inf"))
	if err != nil {
		return E.Cause(err, "list the installed drivers")
	}
	var removeErrors []error
	for _, driverFile := range driverFiles {
		content, readErr := os.ReadFile(driverFile)
		if readErr != nil || !isWintunDriver(content) {
			continue
		}
		err = windows.SetupUninstallOEMInf(filepath.Base(driverFile), 0)
		if errors.Is(err, windows.ERROR_INF_IN_USE_BY_DEVICES) {
			log.Info("the Wintun driver stays: another program uses it")
		} else if err != nil {
			removeErrors = append(removeErrors, E.Cause(err, "remove ", filepath.Base(driverFile)))
		}
	}
	return E.Errors(removeErrors...)
}

// removeAbsentWintunAdapters makes Windows forget the adapters of tunnels that are
// gone: it remembers each one and holds the driver because of it. The library of the
// driver does the same before it creates an adapter and before it removes the driver.
// An adapter that is there, of whatever program, stays.
func removeAbsentWintunAdapters() error {
	class, err := windows.GUIDFromString(netDeviceClass)
	if err != nil {
		return err
	}
	devices, err := windows.SetupDiGetClassDevsEx(&class, `SWD\Wintun`, 0, 0, windows.DevInfo(0), "")
	if err != nil {
		return E.Cause(err, "list the adapters")
	}
	defer devices.Close()
	var removeErrors []error
	for index := 0; ; index++ {
		device, enumerateErr := devices.EnumDeviceInfo(index)
		if enumerateErr != nil {
			break
		}
		var status, problem uint32
		if windows.CM_Get_DevNode_Status(&status, &problem, device.DevInst, 0) == nil {
			continue
		}
		parameters := windows.RemoveDeviceParams{
			ClassInstallHeader: *windows.MakeClassInstallHeader(windows.DIF_REMOVE),
			Scope:              windows.DI_REMOVEDEVICE_GLOBAL,
		}
		err = devices.SetClassInstallParams(device, &parameters.ClassInstallHeader, uint32(unsafe.Sizeof(parameters)))
		if err == nil {
			err = devices.CallClassInstaller(windows.DIF_REMOVE, device)
		}
		if err != nil {
			removeErrors = append(removeErrors, err)
		}
	}
	return E.Errors(removeErrors...)
}
