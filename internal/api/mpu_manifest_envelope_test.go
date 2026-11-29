package api

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cloud37/s3-encryption-gateway/internal/crypto"
	"github.com/stretchr/testify/require"
)

func TestGH438_CompletedMPUReadAfterPasswordChange(t *testing.T) {
	h, backend, _ := newMPUTestHandler(t, "envelope-backup-*")
	km, err := crypto.NewAESKEKManager(map[int][]byte{1: bytes.Repeat([]byte{7}, 32)}, 1)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, km.Close(context.Background())) })
	h.keyManager = km
	installEngine := func(password string) {
		t.Helper()
		eng, err := crypto.NewEngineWithOpts([]byte(password), crypto.WithKeyManager(km), crypto.WithChunking(true), crypto.WithPBKDF2Iterations(crypto.MinPBKDF2Iterations))
		require.NoError(t, err)
		h.engineCache.mu.Lock()
		entry := h.engineCache.entries["test-mpu"]
		closeEngine(entry.engine)
		entry.engine = eng
		h.engineCache.mu.Unlock()
	}
	installEngine("original-password")
	id, router := sec38CreateUpload(t, h, "envelope-backup-bucket", "object")
	plain := []byte("backup-content-across-password-changes")
	part := sec38UploadPart(t, router, "envelope-backup-bucket", "object", id, 1, plain)
	require.Equal(t, http.StatusOK, part.Code, part.Body.String())
	complete := httptest.NewRecorder()
	request := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, part.Header().Get("ETag"))
	router.ServeHTTP(complete, httptest.NewRequest(http.MethodPost, "/envelope-backup-bucket/object?uploadId="+id, strings.NewReader(request)))
	require.Equal(t, http.StatusOK, complete.Code, complete.Body.String())
	require.Equal(t, "3", backend.metadata["envelope-backup-bucket/object.mpu-manifest"][crypto.MetaMPUManifestVersion])
	installEngine("changed-password")
	for _, tc := range []struct {
		name, method, rangeHeader string
		status                    int
		body                      []byte
	}{
		{"GET", http.MethodGet, "", http.StatusOK, plain},
		{"HEAD", http.MethodHead, "", http.StatusOK, nil},
		{"range", http.MethodGet, "bytes=7-13", http.StatusPartialContent, plain[7:14]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "/envelope-backup-bucket/object", nil)
			if tc.rangeHeader != "" {
				r.Header.Set("Range", tc.rangeHeader)
			}
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)
			require.Equal(t, tc.status, w.Code, w.Body.String())
			require.Equal(t, tc.body, w.Body.Bytes())
		})
	}
}
