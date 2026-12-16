package main

import (
	"github.com/sagernet/sing-box/common/badversion"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/libbox"
)

// VPN4TV: the version of the application this daemon was packed with, set by
// the packager (build_boxdd -application-version). Upstream's application
// carries the core's own version, so an update's installer is compared with
// constant.Version; ours has a version of its own ("1.0.0-beta.26" beside a
// core "1.14.0-beta.2-…"), and against the core's no installer of ours was
// ever newer: every update from the app stopped at "This installer is not
// newer than the current application", and went on only through the
// elevated launch behind it.
var applicationVersion string

// What an update's installer has to be newer than.
func installedVersion() string {
	if badversion.IsValid(applicationVersion) {
		return applicationVersion
	}
	return C.Version
}

func installerIsNewer(installerVersion string) bool {
	return libbox.CompareSemver(installerVersion, installedVersion())
}
