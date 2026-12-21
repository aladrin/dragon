package main

import (
	"fmt"
	"io"

	"github.com/aladrin/dragon"
)

func printVersion(w io.Writer) {
	fmt.Fprintln(w, dragon.VersionBanner())
}
