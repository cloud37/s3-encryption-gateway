//go:build !fips

package api

import (
	"crypto/md5" // #nosec G501 -- S3 upload ETag interoperability only, never authentication
	"hash"
)

func newUploadETagHash() hash.Hash { return md5.New() } // #nosec G401 -- S3 upload ETag compatibility, not security
