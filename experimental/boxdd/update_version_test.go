package main

import (
	"testing"

	C "github.com/sagernet/sing-box/constant"
)

func TestInstallerIsNewer(t *testing.T) {
	coreVersion, packedWith := C.Version, applicationVersion
	defer func() { C.Version, applicationVersion = coreVersion, packedWith }()
	C.Version = "1.14.0-beta.2-a72ce04f8"

	// The daemon of a package that names its application.
	applicationVersion = "1.0.0-beta.26"
	for installer, newer := range map[string]bool{
		"1.0.0-beta.27": true,
		"1.0.0-beta.26": false,
		"1.0.0-beta.25": false,
		"1.0.0-beta.9":  false,
		"1.0.0-rc.1":    true,
		"1.0.0":         true,
		"1.0.1-beta.1":  true,
		"0.9.9":         false,
		"not a version": false,
	} {
		if installerIsNewer(installer) != newer {
			t.Errorf("application %s, installer %s: newer = %v, want %v", applicationVersion, installer, !newer, newer)
		}
	}

	// Without one the core's version stands, as upstream has it; this is
	// what refused every installer of ours.
	applicationVersion = ""
	if installedVersion() != C.Version {
		t.Errorf("installed version %q without an application version", installedVersion())
	}
	if installerIsNewer("1.0.0-beta.27") {
		t.Error("1.0.0-beta.27 is newer than the core's 1.14.0-beta.2")
	}
	if !installerIsNewer("1.14.0-beta.3") {
		t.Error("1.14.0-beta.3 is not newer than the core's 1.14.0-beta.2")
	}

	// A string that is no version is not trusted.
	applicationVersion = "latest"
	if installedVersion() != C.Version {
		t.Errorf("installed version %q with an application version that is no version", installedVersion())
	}
}
