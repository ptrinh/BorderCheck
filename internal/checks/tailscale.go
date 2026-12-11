package checks

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/ptrinh/bordercheck/internal/check"
	"github.com/ptrinh/bordercheck/internal/msg"
	"github.com/ptrinh/bordercheck/internal/sysx"
)

// The macOS app's binary is also its CLI, but only when it thinks it was
// started from a terminal (TERM set); under launchd, where the hourly service
// runs, it tries to start the GUI instead, then prints "The Tailscale GUI
// failed to start" or hangs. TAILSCALE_BE_CLI makes it a CLI everywhere. It is
// set for the whole process: every tailscale call (mesh-vpn, tunnels) needs it.
func init() {
	if runtime.GOOS == "darwin" {
		os.Setenv("TAILSCALE_BE_CLI", "1")
	}
}

// tailscaleBin finds the CLI. skip: why there is nothing to ask it (not
// installed, or on macOS not running, where the app's CLI can sit without
// answering).
func tailscaleBin(ctx context.Context) (bin string, skip msg.Text) {
	var fallbacks []string
	switch runtime.GOOS {
	case "darwin":
		fallbacks = []string{"/Applications/Tailscale.app/Contents/MacOS/Tailscale"}
	case "windows":
		fallbacks = []string{`C:\Program Files\Tailscale\tailscale.exe`}
	case "linux": // the service's PATH may lack sbin or snap
		fallbacks = []string{"/usr/bin/tailscale", "/usr/sbin/tailscale", "/usr/local/bin/tailscale", "/snap/bin/tailscale"}
	}
	bin, ok := sysx.Find("tailscale", fallbacks...)
	if !ok {
		return "", msg.Of("tailscale.notInstalled")
	}
	if runtime.GOOS == "darwin" {
		if procs, err := listProcs(ctx); err == nil && !tailscaleRunningMac(procs) {
			return "", msg.Of("tailscale.notRunning")
		}
	}
	return bin, nil
}

var tailscaleNodeRe = regexp.MustCompile(`^[A-Za-z0-9]{6,40}$`)

// TailscaleNode is this machine's node ID on its tailnet (Self.ID of
// `tailscale status --json`, e.g. "nkTjaMYHSB21CNTRL"), or "" when Tailscale
// is not there, not running, or did not say. The portal uses it to set this
// machine's result as a device posture attribute on that node.
func TailscaleNode(ctx context.Context) string {
	bin, skip := tailscaleBin(ctx)
	if skip != nil {
		return ""
	}
	out, err := sysx.RunFor(ctx, 8*time.Second, bin, "status", "--json", "--peers=false")
	if err != nil {
		return ""
	}
	return tailscaleNodeOf(out)
}

func tailscaleNodeOf(statusJSON string) string {
	var st struct {
		Self struct {
			ID string `json:"ID"`
		} `json:"Self"`
	}
	if json.Unmarshal([]byte(statusJSON), &st) != nil || !tailscaleNodeRe.MatchString(st.Self.ID) {
		return ""
	}
	return st.Self.ID
}

func tailscale(ctx context.Context) check.Result {
	bin, skip := tailscaleBin(ctx)
	if skip != nil {
		return check.SkippedMsg(skip)
	}
	out, err := sysx.Run(ctx, bin, "debug", "prefs")
	if sysx.NoAnswer(err) { // running, but its settings could not be read
		return check.Result{Status: check.Error}.WithSummary(msg.Of("tailscale.unreadable", "err", err.Error()))
	}
	if err != nil && runtime.GOOS == "linux" && strings.Contains(strings.ToLower(err.Error()), "denied") {
		return check.SkippedMsg(msg.Of("tailscale.denied", "err", err.Error()))
	}
	if err != nil {
		return check.SkippedMsg(msg.Of("tailscale.unreadable", "err", err.Error()))
	}
	return evalTailscalePrefs(out)
}

// tailscaleRunningMac is whether any part of Tailscale runs: the app, its
// network extension (standalone or App Store) or the open-source tailscaled.
func tailscaleRunningMac(procs []proc) bool {
	for _, p := range procs {
		switch filepath.Base(p.exe) {
		case "Tailscale", "IPNExtension", "tailscaled",
			"io.tailscale.ipn.macsys.network-extension", "io.tailscale.ipn.macos.network-extension":
			return true
		}
	}
	return false
}

// evalTailscalePrefs judges `tailscale debug prefs`. ShieldsUp is the inverse of
// "Allow incoming connections" in the app.
func evalTailscalePrefs(out string) check.Result {
	var p struct{ ShieldsUp *bool }
	if err := json.Unmarshal([]byte(out), &p); err != nil || p.ShieldsUp == nil {
		return check.Errored(msg.Err("tailscale.badPrefs"))
	}
	if *p.ShieldsUp {
		return check.Result{Status: check.Pass}.WithSummary(msg.Of("tailscale.shieldsUp"))
	}
	return check.Result{Status: check.Fail, Severity: check.High}.
		WithSummary(msg.Of("tailscale.open")).WithFix(msg.Of("tailscale.open.fix"))
}
