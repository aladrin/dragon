package main

import (
	"context"
	"io"

	"github.com/aladrin/dragon/internal/shim"
)

func runShim(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return shim.RunDaemon(ctx, args, stdin, stdout, stderr)
}
