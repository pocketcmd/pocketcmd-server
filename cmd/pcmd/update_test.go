package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const releasesJSON = `[
  {"tag_name": "v1.0.3", "draft": false, "prerelease": true},
  {"tag_name": "v2.0.0", "draft": true, "prerelease": false},
  {"tag_name": "v1.0.1", "draft": false, "prerelease": false},
  {"tag_name": "v1.0.2", "draft": false, "prerelease": false},
  {"tag_name": "v0.9.0", "draft": false, "prerelease": false}
]`

func fakeBinary(ver string) string {
	return fmt.Sprintf("#!/bin/sh\necho 'pcmd %s (commit test, built today)'\n", ver)
}

func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type updateHarness struct {
	exe       string
	oldBody   string
	sums      string
	downloads []string
	commands  []string
	restarts  []int
	service   fakeService
}

func newUpdateHarness(t *testing.T, current string) *updateHarness {
	t.Helper()
	h := &updateHarness{oldBody: fakeBinary(current)}

	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.exe = filepath.Join(dir, "pcmd")
	if err := os.WriteFile(h.exe, []byte(h.oldBody), 0o755); err != nil {
		t.Fatal(err)
	}

	name, err := releaseArchive()
	if err != nil {
		t.Skip(err)
	}
	archive := tarGz(t, map[string]string{"pcmd": fakeBinary("1.0.2"), "README.md": "readme"})
	sum := sha256.Sum256(archive)
	h.sums = fmt.Sprintf("%s  %s\n%s  other.tar.gz\n", hex.EncodeToString(sum[:]), name, strings.Repeat("0", 64))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			io.WriteString(w, releasesJSON)
		case "/download/v1.0.2/" + name:
			h.downloads = append(h.downloads, name)
			w.Write(archive)
		case "/download/v1.0.2/checksums.txt":
			io.WriteString(w, h.sums)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	origSource, origExe, origVersion, origRun, origCosign := updateSource, updateExecutable, version, runCommand, lookCosign
	t.Cleanup(func() {
		updateSource, updateExecutable, version, runCommand, lookCosign = origSource, origExe, origVersion, origRun, origCosign
	})
	updateSource = releaseSource{listURL: srv.URL + "/releases", downloadURL: srv.URL + "/download", client: srv.Client()}
	updateExecutable = func() (string, error) { return h.exe, nil }
	version = current
	lookCosign = func() (string, error) { return "", errors.New("not installed") }
	runCommand = func(w io.Writer, name string, args ...string) (int, error) {
		h.commands = append(h.commands, name+" "+strings.Join(args, " "))
		if len(h.restarts) == 0 {
			return 0, nil
		}
		code := h.restarts[0]
		h.restarts = h.restarts[1:]
		return code, nil
	}
	h.service = fakeService{installed: true, running: true}
	h.service.bind(t)
	return h
}

func (h *updateHarness) installed(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(h.exe)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestUpdateInstallsTheNewestReleaseAndRestarts(t *testing.T) {
	h := newUpdateHarness(t, "1.0.1")
	var out bytes.Buffer
	if err := updateCore(context.Background(), &out, "", false); err != nil {
		t.Fatalf("update: %v\n%s", err, out.String())
	}
	if h.installed(t) != fakeBinary("1.0.2") {
		t.Fatal("the binary was not replaced with 1.0.2")
	}
	if want := []string{h.exe + " restart"}; fmt.Sprint(h.commands) != fmt.Sprint(want) {
		t.Fatalf("commands = %v, want %v", h.commands, want)
	}
	for _, s := range []string{"Checksum OK.", "The service is running 1.0.2."} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("output lacks %q:\n%s", s, out.String())
		}
	}
	info, err := os.Stat(h.exe)
	if err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("mode = %v, %v", info.Mode(), err)
	}
}

func TestUpdatePutsThePreviousBinaryBackWhenTheHealthCheckFails(t *testing.T) {
	h := newUpdateHarness(t, "1.0.1")
	h.restarts = []int{exitUnhealthy, exitOK}
	var out bytes.Buffer
	err := updateCore(context.Background(), &out, "", false)
	if code, msg := exitCodeFor(err); code != exitUnhealthy || !strings.Contains(msg, "1.0.1 is running again") {
		t.Fatalf("exit %d %q", code, msg)
	}
	if h.installed(t) != h.oldBody {
		t.Fatal("the previous binary was not put back")
	}
	if len(h.commands) != 2 {
		t.Fatalf("commands = %v", h.commands)
	}
}

func TestUpdateReportsAFailedRestartWithoutRollingBack(t *testing.T) {
	h := newUpdateHarness(t, "1.0.1")
	h.restarts = []int{exitError}
	err := updateCore(context.Background(), io.Discard, "", false)
	if err == nil || !strings.Contains(err.Error(), "run: pcmd restart") {
		t.Fatalf("err = %v", err)
	}
	if h.installed(t) != fakeBinary("1.0.2") {
		t.Fatal("a restart that could not run must not roll back")
	}
}

func TestUpdateLeavesAStoppedServiceStopped(t *testing.T) {
	h := newUpdateHarness(t, "1.0.1")
	h.service.running = false
	var out bytes.Buffer
	if err := updateCore(context.Background(), &out, "", false); err != nil {
		t.Fatal(err)
	}
	if len(h.commands) != 0 || !strings.Contains(out.String(), "pcmd start") {
		t.Fatalf("commands = %v\n%s", h.commands, out.String())
	}
}

func TestUpdateDoesNothingWhenUpToDate(t *testing.T) {
	for _, current := range []string{"1.0.2", "1.1.0"} {
		t.Run(current, func(t *testing.T) {
			h := newUpdateHarness(t, current)
			if err := updateCore(context.Background(), io.Discard, "", false); err != nil {
				t.Fatal(err)
			}
			if len(h.downloads) != 0 || h.installed(t) != h.oldBody {
				t.Fatalf("downloaded %v", h.downloads)
			}
		})
	}
}

func TestUpdateCheckOnlyReports(t *testing.T) {
	h := newUpdateHarness(t, "1.0.1")
	var out bytes.Buffer
	if err := updateCore(context.Background(), &out, "", true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "pcmd 1.0.2 is available (this is 1.0.1). Run: pcmd update") {
		t.Fatalf("output:\n%s", out.String())
	}
	if len(h.downloads) != 0 || h.installed(t) != h.oldBody {
		t.Fatal("--check changed something")
	}
}

func TestUpdateRefusesAChecksumMismatch(t *testing.T) {
	h := newUpdateHarness(t, "1.0.1")
	name, _ := releaseArchive()
	h.sums = strings.Repeat("ab", 32) + "  " + name + "\n"
	err := updateCore(context.Background(), io.Discard, "", false)
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("err = %v", err)
	}
	if h.installed(t) != h.oldBody || len(h.commands) != 0 {
		t.Fatal("a failed verification changed something")
	}
}

func TestUpdateSendsAHomebrewInstallToBrew(t *testing.T) {
	h := newUpdateHarness(t, "1.0.1")
	cask := filepath.Join(t.TempDir(), "Caskroom", "pocketcmd", "1.0.1")
	if err := os.MkdirAll(cask, 0o755); err != nil {
		t.Fatal(err)
	}
	h.exe = filepath.Join(cask, "pcmd")
	if err := os.WriteFile(h.exe, []byte(h.oldBody), 0o755); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := updateCore(context.Background(), &out, "", true); err != nil || !strings.Contains(out.String(), homebrewUpdate) {
		t.Fatalf("check: %v\n%s", err, out.String())
	}
	err := updateCore(context.Background(), io.Discard, "", false)
	if err == nil || !strings.Contains(err.Error(), homebrewUpdate) {
		t.Fatalf("err = %v", err)
	}
	if len(h.downloads) != 0 {
		t.Fatal("a Homebrew install was downloaded over")
	}
}

func TestUpdateRejectsAVersionThatIsNotARelease(t *testing.T) {
	newUpdateHarness(t, "1.0.1")
	for _, v := range []string{"latest", "1.0", "v1.0.2-rc1"} {
		if err := updateCore(context.Background(), io.Discard, v, false); err == nil {
			t.Errorf("%q was accepted", v)
		}
	}
}

func TestParseRelease(t *testing.T) {
	for in, want := range map[string]semver{"1.0.2": {1, 0, 2}, "v10.2.30": {10, 2, 30}} {
		if got, ok := parseRelease(in); !ok || got != want {
			t.Errorf("%s = %v %v", in, got, ok)
		}
	}
	for _, in := range []string{"1.0.0-dev", "dev", "", "v1.0"} {
		if _, ok := parseRelease(in); ok {
			t.Errorf("%q parsed", in)
		}
	}
	if !(semver{1, 0, 9}).less(semver{1, 0, 10}) || (semver{1, 1, 0}).less(semver{1, 0, 9}) {
		t.Error("less compares numerically")
	}
}
