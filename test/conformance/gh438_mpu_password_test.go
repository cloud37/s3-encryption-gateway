//go:build conformance

package conformance

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net/http"
	"strconv"
	"testing"

	"github.com/cloud37/s3-encryption-gateway/internal/config"
	"github.com/cloud37/s3-encryption-gateway/internal/crypto"
	"github.com/cloud37/s3-encryption-gateway/test/harness"
	"github.com/cloud37/s3-encryption-gateway/test/provider"
)

// testGH438_EncryptedMPUPasswordChange reproduces the reported golden path:
// self-contained AES KEK v1, a 100 MiB multipart object and a small single PUT,
// then a gateway restart changing only the encryption password. Separate phase
// subtests close the first gateway before constructing a fresh engine, caches,
// and KeyManager using the same KEK. No direct crypto read replaces HTTP reads.
func testGH438_EncryptedMPUPasswordChange(t *testing.T, inst provider.Instance) {
	t.Helper()
	vk := provider.StartValkey(t.Context(), t)
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	const partSize = 5 * 1024 * 1024
	const partCount = 20
	want := make([]byte, partSize*partCount)
	for i := range want {
		want[i] = byte((i*31 + i/partSize) % 251)
	}
	small := []byte("GH438 single-PUT control remains readable with the retained AES KEK")
	mpuKey, putKey := uniqueKey(t), uniqueKey(t)
	wantHash := sha256.Sum256(want)

	start := func(t *testing.T, password string) *harness.Gateway {
		t.Helper()
		km, err := crypto.NewAESKEKManager(map[int][]byte{1: bytes.Clone(kek)}, 1)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = km.Close(t.Context()) })
		return harness.StartGateway(t, inst,
			harness.WithKeyManager(km),
			harness.WithConfigMutator(func(cfg *config.Config) {
				// Policy engines consult the configuration flag, just like the
				// production server; supplying a test KeyManager alone is not
				// sufficient to enable envelope mode for this bucket policy.
				cfg.Encryption.KeyManager.Enabled = true
			}),
			harness.WithEncryptionPassword(password),
			harness.WithValkeyAddr(vk.Addr),
			harness.WithEncryptedMPUForBucket(inst.Bucket),
		)
	}
	verify := func(t *testing.T, gw *harness.Gateway) {
		t.Helper()
		got := get(t, gw, inst.Bucket, mpuKey)
		if len(got) != len(want) || sha256.Sum256(got) != wantHash {
			t.Fatal("multipart GET length or SHA-256 mismatch")
		}
		if !bytes.Equal(get(t, gw, inst.Bucket, putKey), small) {
			t.Fatal("single-PUT control mismatch")
		}
		req, err := http.NewRequest(http.MethodHead, objectURL(gw, inst.Bucket, mpuKey), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := gw.HTTPClient().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Length") != strconv.Itoa(len(want)) {
			t.Fatalf("HEAD status/length mismatch: status=%d length=%s", resp.StatusCode, resp.Header.Get("Content-Length"))
		}
		for _, bounds := range [][2]int64{
			{0, 1023},
			{partSize - 256, partSize + 255}, // Cross an encrypted MPU part boundary.
			{int64(len(want)) - 1024, int64(len(want)) - 1},
		} {
			got := getRange(t, gw, inst.Bucket, mpuKey, bounds[0], bounds[1])
			if !bytes.Equal(got, want[bounds[0]:bounds[1]+1]) {
				t.Fatalf("range [%d-%d] plaintext mismatch", bounds[0], bounds[1])
			}
		}
	}

	if !t.Run("UploadAndVerifyOriginalPassword", func(t *testing.T) {
		gw := start(t, "gh438-original-password-long-enough")
		put(t, gw, inst.Bucket, putKey, small)
		uploadID := initiateMultipartUpload(t, gw, inst.Bucket, mpuKey)
		completed := false
		t.Cleanup(func() {
			if !completed {
				abortMultipartUpload(t, gw, inst.Bucket, mpuKey, uploadID)
			}
		})
		parts := make([]mpuPart, 0, partCount)
		for i := 0; i < partCount; i++ {
			etag := uploadPart(t, gw, inst.Bucket, mpuKey, uploadID, i+1, want[i*partSize:(i+1)*partSize])
			parts = append(parts, mpuPart{i + 1, etag})
		}
		completeMultipartUpload(t, gw, inst.Bucket, mpuKey, uploadID, parts)
		completed = true

		// Prove this is a persisted v3 companion, not a single-PUT fallback or
		// password-sealed manifest accidentally passing through a warm cache.
		backend := newS3Client(t, inst)
		body, meta, err := backend.GetObject(t.Context(), inst.Bucket, mpuKey+".mpu-manifest", nil, nil)
		if err != nil {
			t.Fatalf("read persisted manifest: %v", err)
		}
		sealed, err := io.ReadAll(body)
		_ = body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if meta[crypto.MetaMPUManifestVersion] != "3" || meta[crypto.MetaObjectFormatVersion] != "mpu-manifest-v3" || len(sealed) == 0 {
			t.Fatalf("expected a nonempty persisted v3 manifest seal: manifest-version=%q format=%q bytes=%d", meta[crypto.MetaMPUManifestVersion], meta[crypto.MetaObjectFormatVersion], len(sealed))
		}
		verify(t, gw)
	}) {
		return
	}

	t.Run("RestartWithChangedPasswordAndRetainedKEK", func(t *testing.T) {
		gw := start(t, "gh438-changed-password-long-enough")
		verify(t, gw)
		t.Logf("GH-438 golden path verified: %d MiB MPU, single PUT, HEAD, and ranges after password-only restart", len(want)/(1024*1024))
	})
}
