package dragon

import (
	"runtime"
	"strings"
	"testing"
)

func TestVersionAndBanner(t *testing.T) {
	v := Version()
	if v == "" || v == "0.0.0-dev" {
		t.Fatalf("expected embedded VERSION, got %q", v)
	}

	wantArch := runtime.GOOS + "/" + runtime.GOARCH
	if got := PlatformArch(); got != wantArch {
		t.Fatalf("PlatformArch() = %q, want %q", got, wantArch)
	}

	banner := VersionBanner()
	if !strings.HasPrefix(banner, "dragon "+v+" (") || !strings.HasSuffix(banner, ")") {
		t.Fatalf("unexpected VersionBanner() format: %q", banner)
	}
}
