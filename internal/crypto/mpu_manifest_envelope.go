package crypto

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
)

// The seal version is independent of the MPU payload and manifest JSON
// versions. A bounded body header avoids provider-specific metadata budgets.
const maxMPUManifestEnvelopeBytes = 64 << 10

type mpuManifestEnvelopeHeader struct {
	Envelope  *KeyEnvelope `json:"envelope"`
	Nonce     []byte       `json:"nonce"`
	Algorithm string       `json:"algorithm"`
}

func envelopeMPUManifestAAD(object ObjectContext, binding [16]byte, header []byte) ([]byte, error) {
	aad, err := buildObjectAAD(aadMPUV2Manifest, object, binding[:])
	if err != nil {
		return nil, err
	}
	// Authenticate the exact serialized header, including the seal version
	// domain, algorithm, nonce and wrapping envelope.
	var out bytes.Buffer
	out.Write(aad)
	if err := writeLengthPrefixed(&out, []byte("s3eg/mpu/manifest-seal/v3")); err != nil {
		return nil, err
	}
	if err := writeLengthPrefixed(&out, header); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func (e *engine) encryptEnvelopeMPUManifest(ctx context.Context, object ObjectContext, binding [16]byte, plain []byte) ([]byte, map[string]string, error) {
	key, err := generateDataKey(aesKeySize)
	if err != nil {
		return nil, nil, err
	}
	defer zeroBytes(key)
	if e.rotationState != nil {
		e.rotationState.BeginWrap()
		defer e.rotationState.EndWrap()
	}
	envelope, err := e.kmsManager.WrapKey(ctx, key, map[string]string{"bucket": object.Bucket, "key": object.Key})
	if err != nil {
		return nil, nil, fmt.Errorf("mpu manifest: wrap key: %w", err)
	}
	if envelope == nil || len(envelope.Ciphertext) == 0 || envelope.Provider == "" {
		return nil, nil, fmt.Errorf("mpu manifest: invalid wrapping envelope")
	}
	nonce, err := e.generateNonceForAlgorithm(e.preferredAlgorithm)
	if err != nil {
		return nil, nil, err
	}
	header, err := json.Marshal(mpuManifestEnvelopeHeader{Envelope: envelope, Nonce: nonce, Algorithm: e.preferredAlgorithm})
	if err != nil {
		return nil, nil, err
	}
	if len(header) > maxMPUManifestEnvelopeBytes {
		return nil, nil, fmt.Errorf("mpu manifest: envelope header too large")
	}
	aead, err := createAEADCipher(e.preferredAlgorithm, key)
	if err != nil {
		return nil, nil, err
	}
	aad, err := envelopeMPUManifestAAD(object, binding, header)
	if err != nil {
		return nil, nil, err
	}
	prefix, err := checkedLengthPrefix(uint64(len(header)))
	if err != nil {
		return nil, nil, err
	}
	body := append(prefix[:], header...)
	body = aead.Seal(body, nonce, plain, aad)
	meta := map[string]string{MetaEncrypted: "true", MetaMPUManifestVersion: "3", MetaObjectFormatVersion: "mpu-manifest-v3", MetaObjectBindingID: base64.RawURLEncoding.EncodeToString(binding[:])}
	return body, meta, nil
}

func (e *engine) decryptEnvelopeMPUManifest(ctx context.Context, object ObjectContext, binding [16]byte, body []byte, meta map[string]string) ([]byte, error) {
	if meta[MetaObjectFormatVersion] != "mpu-manifest-v3" || meta[MetaMPUManifestVersion] != "3" {
		return nil, fmt.Errorf("mpu manifest: inconsistent v3 markers")
	}
	declared, err := parseObjectBindingID(meta[MetaObjectBindingID])
	if err != nil || !bytes.Equal(declared, binding[:]) {
		return nil, fmt.Errorf("mpu manifest: binding mismatch")
	}
	if e.kmsManager == nil {
		return nil, fmt.Errorf("mpu manifest: KeyManager required for v3 seal")
	}
	if len(body) < 4 {
		return nil, fmt.Errorf("mpu manifest: truncated envelope header")
	}
	n := binary.BigEndian.Uint32(body[:4])
	if n == 0 || n > maxMPUManifestEnvelopeBytes {
		return nil, fmt.Errorf("mpu manifest: invalid envelope header size")
	}
	end, err := checkedMetadataEnd(n, uint64(len(body)))
	if err != nil {
		return nil, fmt.Errorf("mpu manifest: truncated envelope header: %w", err)
	}
	raw := body[4:end]
	var header mpuManifestEnvelopeHeader
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, fmt.Errorf("mpu manifest: invalid envelope header: %w", err)
	}
	if header.Envelope == nil || len(header.Envelope.Ciphertext) == 0 || header.Envelope.Provider == "" {
		return nil, fmt.Errorf("mpu manifest: invalid wrapping envelope")
	}
	if !isAlgorithmSupported(header.Algorithm, e.supportedAlgorithms) {
		return nil, fmt.Errorf("mpu manifest: unsupported algorithm")
	}
	nonceSize, err := getNonceSize(header.Algorithm)
	if err != nil || len(header.Nonce) != nonceSize || len(body[end:]) < 16 {
		return nil, fmt.Errorf("mpu manifest: invalid nonce or ciphertext")
	}
	key, err := e.kmsManager.UnwrapKey(ctx, header.Envelope, map[string]string{"bucket": object.Bucket, "key": object.Key})
	defer zeroBytes(key)
	if err != nil {
		return nil, fmt.Errorf("mpu manifest: unwrap key: %w", err)
	}
	if len(key) != aesKeySize {
		return nil, fmt.Errorf("mpu manifest: invalid unwrapped key size")
	}
	aead, err := createAEADCipher(header.Algorithm, key)
	if err != nil {
		return nil, err
	}
	aad, err := envelopeMPUManifestAAD(object, binding, raw)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, header.Nonce, body[end:], aad)
	if err != nil {
		return nil, fmt.Errorf("mpu manifest: authentication failed: %w", err)
	}
	return plain, nil
}
