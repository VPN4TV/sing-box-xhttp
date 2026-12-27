package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The Go this module is built with is the one the patch was written for; the copy differs from it in that one place, runs
// as the same version, is not made twice, and replaces what an interrupted run or an older patch left.
func TestGoForAndroid(t *testing.T) {
	directory := t.TempDir()
	goRoot, err := goForAndroid(directory)
	if err != nil {
		t.Fatal(err)
	}
	original, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join("src", "runtime", runtimeTimeFile)
	before, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(original)), file))
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(goRoot, file))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(after), runtimeTimeFunction+runtimeTimePatch) {
		t.Fatal("the choice is not patched")
	}
	if strings.Replace(string(after), runtimeTimePatch, "", 1) != string(before) {
		t.Fatal("something else in the file has changed")
	}
	command := exec.Command(filepath.Join(goRoot, "bin", "go"), "env", "GOROOT")
	command.Env = append(os.Environ(), "GOROOT="+goRoot, "GOTOOLCHAIN=local")
	output, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(output)) != goRoot {
		t.Fatal("the copy works with another Go: ", string(output))
	}

	marker := filepath.Join(goRoot, "marker")
	err = os.WriteFile(marker, nil, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, err = goForAndroid(directory)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(marker); err != nil {
		t.Fatal("a copy that is right was made again")
	}

	// An older patch, and a read-only rest of an interrupted copy beside it.
	err = os.WriteFile(filepath.Join(goRoot, file), before, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	rest := filepath.Join(goRoot+".partial", "src")
	err = os.MkdirAll(rest, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	err = os.WriteFile(filepath.Join(rest, "file"), nil, 0o444)
	if err != nil {
		t.Fatal(err)
	}
	err = os.Chmod(rest, 0o555)
	if err != nil {
		t.Fatal(err)
	}
	_, err = goForAndroid(directory)
	if err != nil {
		t.Fatal(err)
	}
	again, err := os.ReadFile(filepath.Join(goRoot, file))
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(after) {
		t.Fatal("an old copy was taken for the right one")
	}
	if _, err = os.Stat(marker); err == nil {
		t.Fatal("the old copy was not replaced")
	}
	if _, err = os.Stat(goRoot + ".partial"); err == nil {
		t.Fatal("the rest of the interrupted copy is still there")
	}
}

func TestRuntimePatchRefusesAnotherRuntime(t *testing.T) {
	// The same function with something else around it: a newer Go.
	_, err := patchRuntimeTime("package runtime\n\n" + runtimeTimeFunction + "\tuse64bitsTimeOn32bits = false\n}\n")
	if err == nil {
		t.Fatal("a runtime the patch was not written for must stop the build")
	}
}
