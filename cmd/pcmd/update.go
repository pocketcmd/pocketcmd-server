package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

const (
	releaseRepo       = "pocketcmd/pocketcmd-server"
	maxReleaseArchive = 256 << 20
	homebrewUpdate    = "brew upgrade --cask pocketcmd && pcmd restart"
)

type releaseSource struct {
	listURL     string
	downloadURL string
	client      *http.Client
}

var updateSource = releaseSource{
	listURL:     "https://api.github.com/repos/" + releaseRepo + "/releases?per_page=100",
	downloadURL: "https://github.com/" + releaseRepo + "/releases/download",
	client:      &http.Client{Timeout: 5 * time.Minute},
}

var (
	updateExecutable = os.Executable
	lookCosign       = func() (string, error) { return exec.LookPath("cosign") }
	runCommand       = func(w io.Writer, name string, args ...string) (int, error) {
		c := exec.Command(name, args...)
		c.Stdin, c.Stdout, c.Stderr = os.Stdin, w, w
		err := c.Run()
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		if err != nil {
			return -1, err
		}
		return 0, nil
	}
)

func newUpdateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "update [version]",
		Short: "Update pcmd to the newest release and restart the service",
		Long: `Download the newest release (or the given one) from GitHub, verify it against the
release's checksums.txt and, when cosign is installed, the checksums' signature, then
replace this binary in place and restart the running service. When the new version
fails its health check the previous binary is put back and restarted, and the command
exits 4. A directory you cannot write to is updated through sudo; a Homebrew install
is updated with brew instead.`,
		Example: `  pcmd update
  pcmd update --check
  pcmd update v1.0.1   # install a specific release, also an older one`,
		Args: cobra.MaximumNArgs(1),
		RunE: runUpdate,
	}
	cmd.Flags().Bool("check", false, "Only report whether a newer release exists")
	return cmd
}

func runUpdate(cmd *cobra.Command, args []string) error {
	checkOnly, _ := cmd.Flags().GetBool("check")
	want := ""
	if len(args) == 1 {
		want = args[0]
	}
	return updateCore(cmd.Context(), cmd.OutOrStdout(), want, checkOnly)
}

func updateCore(ctx context.Context, w io.Writer, want string, checkOnly bool) error {
	exe, err := updateExecutable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return fmt.Errorf("locate this binary: %w", err)
	}
	brew := strings.Contains(exe, "/Caskroom/")

	var target semver
	if want != "" {
		v, ok := parseRelease(want)
		if !ok {
			return fmt.Errorf("%q is not a release version like v1.0.2", want)
		}
		target = v
	} else {
		fmt.Fprintf(w, "Checking the newest release of %s...\n", releaseRepo)
		if target, err = updateSource.newest(ctx); err != nil {
			return err
		}
	}

	current, isRelease := parseRelease(version)
	switch {
	case isRelease && current == target:
		fmt.Fprintf(w, "pcmd %s is up to date.\n", version)
		return nil
	case isRelease && target.less(current) && want == "":
		fmt.Fprintf(w, "This pcmd (%s) is newer than the newest release (%s); nothing to do.\n", version, target)
		return nil
	}
	if checkOnly {
		how := "pcmd update"
		if brew {
			how = homebrewUpdate
		}
		fmt.Fprintf(w, "pcmd %s is available (this is %s). Run: %s\n", target, version, how)
		return nil
	}
	if brew {
		return fmt.Errorf("%s is managed by Homebrew; update it with: %s", exe, homebrewUpdate)
	}
	if err := checkPrivileges(currentPrivileges()); err != nil {
		return err
	}

	tmp, err := os.MkdirTemp("", "pcmd-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	newBin := filepath.Join(tmp, "pcmd")
	if err := fetchRelease(ctx, w, target, newBin, tmp); err != nil {
		return err
	}

	st := svc.status()
	prev := filepath.Join(tmp, "pcmd.previous")
	if err := copyExecutable(exe, prev); err != nil {
		return fmt.Errorf("keep a copy of the current binary: %w", err)
	}
	if err := placeBinary(w, newBin, exe); err != nil {
		return fmt.Errorf("install %s: %w", exe, err)
	}
	fmt.Fprintf(w, "Installed pcmd %s to %s.\n", target, exe)

	switch {
	case !st.Installed:
		fmt.Fprintln(w, "No service is installed. A server running in the foreground keeps the old version until you start it again.")
		return nil
	case !st.Running:
		fmt.Fprintln(w, "The service is stopped; start it with: pcmd start")
		return nil
	}

	fmt.Fprintln(w, "Restarting the service...")
	code, err := runCommand(w, exe, "restart")
	if err == nil && code == exitOK {
		fmt.Fprintf(w, "The service is running %s.\n", target)
		return nil
	}
	if err != nil || code != exitUnhealthy {
		return fmt.Errorf("pcmd %s is installed but the service could not be restarted; run: pcmd restart", target)
	}

	fmt.Fprintf(w, "Warning: %s failed its health check; putting %s back.\n", target, version)
	if err := placeBinary(w, prev, exe); err != nil {
		return exitWith(exitUnhealthy, fmt.Sprintf("%s failed its health check and the previous binary could not be put back: %v", target, err))
	}
	if code, err := runCommand(w, exe, "restart"); err == nil && code == exitOK {
		return exitWith(exitUnhealthy, fmt.Sprintf("the update to %s failed its health check; %s is running again (see 'pcmd logs')", target, version))
	}
	return exitWith(exitUnhealthy, fmt.Sprintf("the update to %s failed its health check and %s did not come back up either; see 'pcmd logs' and 'pcmd status'", target, version))
}

// fetchRelease leaves a verified, runnable binary at dst or changes nothing.
func fetchRelease(ctx context.Context, w io.Writer, target semver, dst, tmp string) error {
	archiveName, err := releaseArchive()
	if err != nil {
		return err
	}
	base := updateSource.downloadURL + "/v" + target.String()

	fmt.Fprintf(w, "Downloading %s %s...\n", archiveName, "v"+target.String())
	archive, err := updateSource.get(ctx, base+"/"+archiveName, maxReleaseArchive)
	if err != nil {
		return fmt.Errorf("download %s: %w", archiveName, err)
	}
	sums, err := updateSource.get(ctx, base+"/checksums.txt", 1<<20)
	if err != nil {
		return fmt.Errorf("download checksums.txt: %w", err)
	}
	expected, err := checksumFor(sums, archiveName)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(archive)
	if got := hex.EncodeToString(sum[:]); got != expected {
		return fmt.Errorf("checksum mismatch for %s (expected %s, got %s); nothing was changed", archiveName, expected, got)
	}
	fmt.Fprintln(w, "Checksum OK.")
	if err := verifySignature(ctx, w, base, sums, tmp); err != nil {
		return err
	}

	if err := extractBinary(archive, dst); err != nil {
		return err
	}
	out, err := exec.CommandContext(ctx, dst, "--version").Output()
	if err != nil || !strings.Contains(string(out), " "+target.String()+" ") {
		return fmt.Errorf("the downloaded pcmd does not report version %s on this machine (%v); nothing was changed", target, err)
	}
	return nil
}

func verifySignature(ctx context.Context, w io.Writer, base string, sums []byte, tmp string) error {
	cosign, err := lookCosign()
	if err != nil {
		fmt.Fprintln(w, "cosign is not installed; skipping the signature check (the checksum is verified).")
		return nil
	}
	bundle, err := updateSource.get(ctx, base+"/checksums.txt.sigstore.json", 1<<20)
	var status *httpStatusError
	if errors.As(err, &status) && status.code == http.StatusNotFound {
		fmt.Fprintln(w, "Warning: this release publishes no cosign signature; skipping the signature check.")
		return nil
	}
	if err != nil {
		return fmt.Errorf("download the signature: %w", err)
	}
	sumsPath := filepath.Join(tmp, "checksums.txt")
	bundlePath := sumsPath + ".sigstore.json"
	if err := os.WriteFile(sumsPath, sums, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(bundlePath, bundle, 0o600); err != nil {
		return err
	}
	out, err := exec.CommandContext(ctx, cosign, "verify-blob",
		"--bundle", bundlePath,
		"--certificate-identity-regexp", "^"+regexp.QuoteMeta("https://github.com/"+releaseRepo+"/"),
		"--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
		sumsPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("cosign signature verification failed; nothing was changed: %s", strings.TrimSpace(string(out)))
	}
	fmt.Fprintln(w, "Signature OK.")
	return nil
}

type semver [3]int

var releaseVersion = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)$`)

func parseRelease(s string) (semver, bool) {
	m := releaseVersion.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return semver{}, false
	}
	var v semver
	for i := range v {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return semver{}, false
		}
		v[i] = n
	}
	return v, true
}

func (v semver) less(o semver) bool {
	for i := range v {
		if v[i] != o[i] {
			return v[i] < o[i]
		}
	}
	return false
}

func (v semver) String() string { return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]) }

type httpStatusError struct {
	url  string
	code int
}

func (e *httpStatusError) Error() string { return fmt.Sprintf("GET %s: HTTP %d", e.url, e.code) }

func (s releaseSource) get(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pcmd/"+version)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &httpStatusError{url: url, code: resp.StatusCode}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("GET %s: larger than %d bytes", url, limit)
	}
	return b, nil
}

// Highest by number, not newest upload, so a hotfix for an older line never shadows a newer release.
func (s releaseSource) newest(ctx context.Context) (semver, error) {
	body, err := s.get(ctx, s.listURL, 16<<20)
	if err != nil {
		return semver{}, fmt.Errorf("list the releases of %s: %w", releaseRepo, err)
	}
	var releases []struct {
		Tag        string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if err := json.Unmarshal(body, &releases); err != nil {
		return semver{}, fmt.Errorf("list the releases of %s: %w", releaseRepo, err)
	}
	var best semver
	found := false
	for _, r := range releases {
		if r.Draft || r.Prerelease || !strings.HasPrefix(r.Tag, "v") {
			continue
		}
		if v, ok := parseRelease(r.Tag); ok && (!found || best.less(v)) {
			best, found = v, true
		}
	}
	if !found {
		return semver{}, fmt.Errorf("no release of %s found", releaseRepo)
	}
	return best, nil
}

func releaseArchive() (string, error) {
	goos, goarch := runtime.GOOS, runtime.GOARCH
	if goos != "linux" && goos != "darwin" {
		return "", fmt.Errorf("no release is built for %s", goos)
	}
	if goarch != "amd64" && goarch != "arm64" {
		return "", fmt.Errorf("no release is built for %s/%s", goos, goarch)
	}
	if goos == "darwin" && goarch == "amd64" && underRosetta() {
		goarch = "arm64"
	}
	return fmt.Sprintf("pocketcmd_%s_%s.tar.gz", goos, goarch), nil
}

func underRosetta() bool {
	out, err := exec.Command("sysctl", "-n", "sysctl.proc_translated").Output()
	return err == nil && strings.TrimSpace(string(out)) == "1"
}

func checksumFor(sums []byte, name string) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			return strings.ToLower(f[0]), nil
		}
	}
	return "", fmt.Errorf("checksums.txt lists no %s", name)
}

func extractBinary(archive []byte, dst string) error {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return fmt.Errorf("read the archive: %w", err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return errors.New("the archive has no pcmd binary")
		}
		if err != nil {
			return fmt.Errorf("read the archive: %w", err)
		}
		if h.Typeflag != tar.TypeReg || strings.TrimPrefix(h.Name, "./") != "pcmd" {
			continue
		}
		f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, io.LimitReader(tr, maxReleaseArchive))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		return err
	}
}

func copyExecutable(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

// placeBinary renames over dst so a running process keeps its old inode; without write access to the directory it goes through sudo.
func placeBinary(w io.Writer, src, dst string) error {
	f, err := os.CreateTemp(filepath.Dir(dst), ".pcmd-update-*")
	if errors.Is(err, fs.ErrPermission) {
		fmt.Fprintf(w, "%s is not writable; replacing %s with sudo.\n", filepath.Dir(dst), dst)
		code, err := runCommand(w, "sudo", "install", "-m", "0755", src, dst)
		if err != nil {
			return err
		}
		if code != 0 {
			return fmt.Errorf("sudo install exited %d", code)
		}
		return nil
	}
	if err != nil {
		return err
	}
	staged := f.Name()
	f.Close()
	err = copyExecutable(src, staged)
	if err == nil {
		err = os.Chmod(staged, 0o755)
	}
	if err == nil {
		err = os.Rename(staged, dst)
	}
	if err != nil {
		os.Remove(staged)
	}
	return err
}
