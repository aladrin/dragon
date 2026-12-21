package dragon

import (
	_ "embed"
	"fmt"
	"runtime"
	"strings"
)

//go:embed VERSION
var rawEmbeddedVersion string

// RepoURL is the canonical upstream repository URL for dragon.
const RepoURL = "https://github.com/aladrin/dragon"

// Version returns the semantic version string embedded from VERSION at compile time.
func Version() string {
	v := strings.TrimSpace(rawEmbeddedVersion)
	if v == "" {
		return "0.0.0-dev"
	}
	return v
}

// PlatformArch returns the compiled OS/architecture pair (e.g. "linux/amd64").
func PlatformArch() string {
	return runtime.GOOS + "/" + runtime.GOARCH
}

// VersionBanner formats the single-line CLI version output.
func VersionBanner() string {
	return fmt.Sprintf("dragon %s (%s)", Version(), PlatformArch())
}
