package version

import (
	"runtime/debug"
)

// Version is the release number of tlstap and tapctl, and of doc/openapi.yaml. A variable
// rather than a constant so a build can override it with
// -ldflags "-X tlstap/version.Version=...".
var Version = "0.1.0"

// String returns Version plus the commit the binary was built from, as recorded
// by the Go toolchain, e.g. "0.1.0 (4e225a6, modified)".
func String() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return Version
	}

	var revision string
	modified := false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if revision == "" {
		return Version
	}

	if len(revision) > 7 {
		revision = revision[:7]
	}
	if modified {
		return Version + " (" + revision + ", modified)"
	}
	return Version + " (" + revision + ")"
}
