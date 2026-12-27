package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

// The Go runtime chooses at start between the 32-bit and the 64-bit time variants of futex and timer_settime on 32-bit
// Linux, by the kernel's version (since Go 1.26.3). On Android that choice can only do harm:
//
//   - Go 1.26.3 and 1.26.4 end the process when the version does not parse («4.9.37_s5», the kernels of HiSilicon):
//     every release of the app from 5.3.0 to 5.8.7 closed on such TVs a second after the start, without a trace. Fixed
//     in Go 1.26.5 (golang/go#79612).
//   - Android 8 to 10 refuses the 64-bit variants to apps whatever the kernel is. With a kernel of 5.1 or newer the
//     runtime takes them for granted, and the first wakeup of a thread ends in a segmentation fault. Still so in
//     Go 1.26.10 (golang/go#83366).
//
// The 32-bit variants are what Android's own 32-bit libc calls, so they are there on every device, and the runtime uses
// them for relative times only: 2038 does not concern them. They are always taken on Android.
//
// Go below 1.26.5 is no way back for another reason: on 32-bit its moveSliceNoCap marks a word of a neighbouring object
// as a pointer, and the collector ends the process with «found bad pointer in Go heap» (golang/go#80004), the most
// frequent crash of the app on TVs from Go 1.26.0 on.
const (
	runtimeTimeFile     = "os_linux32.go"
	runtimeTimeFunction = "func configure64bitsTimeOn32BitsArchitectures() {\n"
	runtimeTimePatch    = "\tif GOOS == \"android\" {\n\t\treturn // VPN4TV, see cmd/internal/build_libbox/android_runtime.go\n\t}\n"
	// The file the patch was written for, SHA-256: the same in Go 1.26.5 to 1.26.10.
	runtimeTimeChecksum = "b62a334599c90600e81578effa23aef13c58f5ed18ca127a4d267fe81a0f49e5"
)

// patchRuntimeTime makes the runtime's choice «32-bit» on Android. It takes only the file it was written for: in another
// one the function may mean something else, and the build has to stop until somebody has read it.
func patchRuntimeTime(source string) (string, error) {
	checksum := sha256.Sum256([]byte(source))
	if hex.EncodeToString(checksum[:]) != runtimeTimeChecksum {
		return "", E.New(runtimeTimeFile, " of this Go is not the one the patch was written for: read it, then update android_runtime.go")
	}
	return strings.Replace(source, runtimeTimeFunction, runtimeTimeFunction+runtimeTimePatch, 1), nil
}

// goForAndroid returns a copy of the Go this module asks for with the runtime patched, made under directory when it is
// not there yet or is another one. A copy, because `go build -overlay` refuses files of a Go that lives in the module
// cache, where go.mod's version is downloaded to; that one stays as it is.
func goForAndroid(directory string) (string, error) {
	output, err := exec.Command("go", "env", "GOROOT", "GOVERSION").Output()
	if err != nil {
		return "", E.Cause(err, "go env")
	}
	original, version, _ := strings.Cut(strings.TrimSpace(string(output)), "\n")
	output, err = exec.Command("go", "list", "-m", "-f", "{{.GoVersion}}").Output()
	if err != nil {
		return "", E.Cause(err, "go list")
	}
	// A newer Go installed on the machine is used instead of go.mod's: that is how a runtime changes unnoticed.
	if wanted := "go" + strings.TrimSpace(string(output)); version != wanted {
		return "", E.New("go.mod asks for ", wanted, ", this is ", version, ": run with GOTOOLCHAIN=", wanted)
	}
	source, err := os.ReadFile(filepath.Join(original, "src", "runtime", runtimeTimeFile))
	if err != nil {
		return "", err
	}
	patched, err := patchRuntimeTime(string(source))
	if err != nil {
		return "", err
	}
	goRoot := filepath.Join(directory, version+"-android")
	existing, err := os.ReadFile(filepath.Join(goRoot, "src", "runtime", runtimeTimeFile))
	if err == nil && string(existing) == patched {
		return goRoot, nil
	}
	err = os.MkdirAll(directory, 0o755)
	if err != nil {
		return "", err
	}
	copyFlags := "-R"
	if runtime.GOOS == "darwin" {
		copyFlags = "-cR" // clones: the copy takes no space of its own
	}
	// The copy gets its name when it is whole. The module cache is read-only, and so is what an interrupted run left.
	partial := goRoot + ".partial"
	for _, path := range []string{partial, goRoot} {
		if _, err = os.Lstat(path); err != nil {
			continue
		}
		err = run("chmod", "-R", "u+w", path)
		if err != nil {
			return "", err
		}
		err = os.RemoveAll(path)
		if err != nil {
			return "", err
		}
	}
	err = run("cp", copyFlags, original, partial)
	if err != nil {
		return "", err
	}
	err = run("chmod", "-R", "u+w", partial)
	if err != nil {
		return "", err
	}
	err = os.WriteFile(filepath.Join(partial, "src", "runtime", runtimeTimeFile), []byte(patched), 0o644)
	if err != nil {
		return "", err
	}
	return goRoot, os.Rename(partial, goRoot)
}

func run(name string, args ...string) error {
	output, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return E.Cause(err, name, " ", strings.Join(args, " "), ": ", strings.TrimSpace(string(output)))
	}
	return nil
}

// useGo makes every go command run from here on, gomobile's included, the one in goRoot.
func useGo(goRoot string) {
	os.Setenv("GOROOT", goRoot)
	os.Setenv("GOTOOLCHAIN", "local")
	os.Setenv("PATH", filepath.Join(goRoot, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
}
