package crypto

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"maps"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGH438_EnvelopeManifestSurvivesPasswordChange(t *testing.T) {
	ctx := context.Background()
	km, err := NewAESKEKManager(map[int][]byte{1: bytes.Repeat([]byte{7}, 32)}, 1)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, km.Close(ctx)) })
	newEngine := func(password string) EncryptionEngine {
		eng, err := NewEngineWithOpts([]byte(password), WithKeyManager(km), WithPBKDF2Iterations(MinPBKDF2Iterations))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, eng.(io.Closer).Close()) })
		return eng
	}
	writer, reader := newEngine("original-password"), newEngine("changed-password")
	object := ObjectContext{Bucket: "backup", Key: "object.mpu-manifest"}
	var binding [16]byte
	binding[0] = 1
	plain := []byte(`{"wrapped_dek":"payload-envelope","iv_prefix":"private"}`)
	ct, meta, err := EncryptMPUManifest(ctx, writer, object, binding, plain)
	require.NoError(t, err)
	got, err := DecryptMPUManifest(ctx, reader, object, binding, ct, meta)
	require.NoError(t, err, "envelope-mode manifest must not depend on the original password")
	require.Equal(t, plain, got)
	require.Equal(t, "3", meta[MetaMPUManifestVersion])
	require.NotContains(t, meta, MetaKDFParams)
}

func TestGH438_EnvelopeManifestRejectsTamperingAndMissingKeyManager(t *testing.T) {
	ctx := context.Background()
	km, err := NewAESKEKManager(map[int][]byte{1: bytes.Repeat([]byte{7}, 32)}, 1)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, km.Close(ctx)) })
	eng, err := NewEngineWithOpts([]byte("original-password"), WithKeyManager(km))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, eng.(io.Closer).Close()) })
	object := ObjectContext{Bucket: "backup", Key: "object.mpu-manifest"}
	var binding [16]byte
	binding[0] = 1
	body, meta, err := EncryptMPUManifest(ctx, eng, object, binding, []byte("manifest"))
	require.NoError(t, err)
	for _, tc := range []struct {
		name   string
		mutate func([]byte, map[string]string)
	}{
		{"ciphertext", func(b []byte, _ map[string]string) { b[len(b)-1] ^= 1 }},
		{"oversized header", func(b []byte, _ map[string]string) { binary.BigEndian.PutUint32(b, maxMPUManifestEnvelopeBytes+1) }},
		{"empty header", func(b []byte, _ map[string]string) { binary.BigEndian.PutUint32(b, 0) }},
		{"malformed json", func(b []byte, _ map[string]string) { b[4] = '!' }},
		{"format downgrade", func(_ []byte, m map[string]string) { m[MetaObjectFormatVersion] = "mpu-manifest-v2" }},
		{"version downgrade", func(_ []byte, m map[string]string) { m[MetaMPUManifestVersion] = "2" }},
		{"binding", func(_ []byte, m map[string]string) { delete(m, MetaObjectBindingID) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, m := bytes.Clone(body), maps.Clone(meta)
			tc.mutate(b, m)
			_, err := DecryptMPUManifest(ctx, eng, object, binding, b, m)
			require.Error(t, err)
		})
	}
	for _, b := range [][]byte{body[:3], body[:10], body[:len(body)-1]} {
		_, err := DecryptMPUManifest(ctx, eng, object, binding, b, meta)
		require.Error(t, err)
	}
	_, err = DecryptMPUManifest(ctx, eng, ObjectContext{Bucket: "other", Key: object.Key}, binding, body, meta)
	require.Error(t, err)
	// A syntactically valid changed header must still fail authentication,
	// even when the same envelope unwraps successfully.
	n := binary.BigEndian.Uint32(body[:4])
	var header mpuManifestEnvelopeHeader
	require.NoError(t, json.Unmarshal(body[4:4+n], &header))
	header.Envelope.KeyID += "changed"
	raw, err := json.Marshal(header)
	require.NoError(t, err)
	prefix, err := checkedLengthPrefix(uint64(len(raw)))
	require.NoError(t, err)
	changed := append(prefix[:], raw...)
	changed = append(changed, body[4+n:]...)
	_, err = DecryptMPUManifest(ctx, eng, object, binding, changed, meta)
	require.Error(t, err)
	passwordOnly, err := NewEngineWithOpts([]byte("original-password"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, passwordOnly.(io.Closer).Close()) })
	_, err = DecryptMPUManifest(ctx, passwordOnly, object, binding, body, meta)
	require.Error(t, err)
}

func TestGH438_LegacyPasswordManifestRemainsReadableWithKeyManager(t *testing.T) {
	ctx := context.Background()
	legacy, err := NewEngineWithOpts([]byte("original-password"), WithPBKDF2Iterations(MinPBKDF2Iterations))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, legacy.(io.Closer).Close()) })
	object := ObjectContext{Bucket: "backup", Key: "object.mpu-manifest"}
	var binding [16]byte
	binding[0] = 1
	body, meta, err := EncryptMPUManifest(ctx, legacy, object, binding, []byte("legacy"))
	require.NoError(t, err)
	require.Equal(t, "2", meta[MetaMPUManifestVersion])
	km, err := NewAESKEKManager(map[int][]byte{1: bytes.Repeat([]byte{7}, 32)}, 1)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, km.Close(ctx)) })
	SetKeyManager(legacy, km)
	plain, err := DecryptMPUManifest(ctx, legacy, object, binding, body, meta)
	require.NoError(t, err)
	require.Equal(t, []byte("legacy"), plain)
}

func TestGH438_EnvelopeManifestReadsAcrossKEKPromotion(t *testing.T) {
	ctx := context.Background()
	keys := map[int][]byte{1: bytes.Repeat([]byte{7}, 32), 2: bytes.Repeat([]byte{8}, 32)}
	oldKM, err := NewAESKEKManager(keys, 1)
	require.NoError(t, err)
	newKM, err := NewAESKEKManager(keys, 2)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, oldKM.Close(ctx)); require.NoError(t, newKM.Close(ctx)) })
	writer, err := NewEngineWithOpts([]byte("original-password"), WithKeyManager(oldKM))
	require.NoError(t, err)
	reader, err := NewEngineWithOpts([]byte("changed-password"), WithKeyManager(newKM))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, writer.(io.Closer).Close()); require.NoError(t, reader.(io.Closer).Close()) })
	object := ObjectContext{Bucket: "backup", Key: "object.mpu-manifest"}
	var binding [16]byte
	binding[0] = 1
	body, meta, err := EncryptMPUManifest(ctx, writer, object, binding, []byte("old version"))
	require.NoError(t, err)
	plain, err := DecryptMPUManifest(ctx, reader, object, binding, body, meta)
	require.NoError(t, err)
	require.Equal(t, []byte("old version"), plain)
	body, meta, err = EncryptMPUManifest(ctx, reader, object, binding, []byte("new version"))
	require.NoError(t, err)
	plain, err = DecryptMPUManifest(ctx, reader, object, binding, body, meta)
	require.NoError(t, err)
	require.Equal(t, []byte("new version"), plain)
}
