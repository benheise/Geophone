package tephra

// This file is Geophone's, not Tephra's: it puts the vendored library into the binary. Tephra's own files here
// (SHA256SUMS lists them) are changed only by vendoring a newer release (VENDORED.txt).

import (
	"bytes"
	_ "embed"
	"sync"
)

//go:embed tephra.json
var libraryJSON []byte

// Default returns the vendored library, parsed and compiled once.
var Default = sync.OnceValues(func() (*Library, error) { return Parse(bytes.NewReader(libraryJSON)) })
