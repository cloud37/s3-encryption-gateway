//go:build fips

package api

import "hash"

// Preserve the FIPS profile's prohibition on MD5 for original ETags.
func newUploadETagHash() hash.Hash { return nil }
