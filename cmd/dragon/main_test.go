package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/aladrin/dragon"
)

func TestCLIDispatch(t *testing.T) {
	var out, errOut bytes.Buffer

	if code := run([]string{"version"}, &out, &errOut); code != 0 {
		t.Fatalf("version exit = %d, want 0", code)
	}
	if got := strings.TrimSpace(out.String()); got != dragon.VersionBanner() {
		t.Fatalf("version output = %q, want %q", got, dragon.VersionBanner())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"help"}, &out, &errOut); code != 0 {
		t.Fatalf("help exit = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "dragon keeper") {
		t.Fatalf("help output missing expected usage text: %q", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"cpu"}, &out, &errOut); code != 1 {
		t.Fatalf("stub command exit = %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "not yet implemented") {
		t.Fatalf("stub stderr = %q, want not yet implemented", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"bogus"}, &out, &errOut); code != 2 {
		t.Fatalf("unknown command exit = %d, want 2", code)
	}

	out.Reset()
	errOut.Reset()
	if code := run(nil, &out, &errOut); code != 2 {
		t.Fatalf("no-args exit = %d, want 2", code)
	}
}
