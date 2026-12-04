// Command openapi-gen writes the OpenAPI document of the REST API (used by
// go generate, see api/embed.go). It is a development tool, not released.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/retyc/retyc-paste/internal/openapi"
)

func main() {
	out := flag.String("o", "", "output file (default: stdout)")
	flag.Parse()
	doc, err := openapi.Generate()
	if err != nil {
		fmt.Fprintln(os.Stderr, "openapi-gen:", err)
		os.Exit(1)
	}
	if *out == "" {
		_, err = os.Stdout.Write(doc)
	} else {
		err = os.WriteFile(*out, doc, 0o644) //nolint:gosec // generated public document
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "openapi-gen:", err)
		os.Exit(1)
	}
}
