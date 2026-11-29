package crypto

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/cloud37/s3-encryption-gateway/internal/debug"
	"github.com/cloud37/s3-encryption-gateway/internal/objectmeta"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

const (
	// Key derivation parameters — per-object iteration count is now configurable
	// via engine.pbkdf2Iterations; the legacy constant is kept in kdf.go as
	// LegacyPBKDF2Iterations for decrypt fallback.
	aesKeySize = 32 // 256 bits
	saltSize   = 32 // 256 bits
	nonceSize  = 12 // 96 bits for GCM
	tagSize    = 16 // 128 bits authentication tag

	// Metadata keys for encryption information
	MetaEncrypted    = "x-amz-meta-encrypted"
	MetaAlgorithm    = "x-amz-meta-encryption-algorithm"
	MetaKeySalt      = "x-amz-meta-encryption-key-salt"
	MetaIV           = "x-amz-meta-encryption-iv"
	MetaAuthTag      = "x-amz-meta-encryption-auth-tag"
	MetaOriginalSize = "x-amz-meta-encryption-original-size"
	MetaOriginalETag = "x-amz-meta-encryption-original-etag"

	MetaWrappedKeyCiphertext = "x-amz-meta-encryption-wrapped-key"
	MetaKMSKeyID             = "x-amz-meta-encryption-kms-id"
	MetaKMSProvider          = "x-amz-meta-encryption-kms-provider"
	MetaContentType          = "x-amz-meta-encryption-content-type"
	MetaCacheControl         = "x-amz-meta-encryption-cache-control"
	MetaContentDisposition   = "x-amz-meta-encryption-content-disposition"
	MetaContentEncoding      = "x-amz-meta-encryption-content-encoding"
	MetaContentLanguage      = "x-amz-meta-encryption-content-language"
	MetaExpires              = "x-amz-meta-encryption-expires"
	// MetaKDFParams stores the KDF algorithm and parameters used to derive the
	// per-object encryption key. Format: "pbkdf2-sha256:<iterations>" or
	// "argon2id:<time>:<memory_kib>:<threads>".
	// Absent on objects written before V1.0-SEC-H03.
	MetaKDFParams = "x-amz-meta-encryption-kdf-params"

	// Metadata encryption blob (V1.0-CRYPTO-3).
	// MetaEncryptedMetadata is the full key for the encrypted metadata blob.
	// MetaEncryptedMetadataCompact is the compacted alias.
	MetaEncryptedMetadata        = "x-amz-meta-enc-metadata"
	MetaEncryptedMetadataCompact = "x-amz-meta-em"

	// Fallback metadata storage keys
	MetaFallbackMode    = "x-amz-meta-encryption-fallback"
	MetaFallbackPointer = "x-amz-meta-encryption-fallback-ptr"
	// MetaFallbackVersion distinguishes on-disk formats for the metadata fallback path.
	// "1" (or absent): legacy format — chunked ciphertext wrapped in a second outer AEAD Seal.
	// "2": streaming format — raw [4-byte-BE metadata_length][metadata_json][chunked_stream],
	//      no outer AEAD wrapper (per-chunk AEAD from the chunked layer is sufficient).
	MetaFallbackVersion = "x-amz-meta-encryption-fallback-version"

	// Legacy marker for objects encrypted before AAD was introduced.
	// The no-AAD fallback in Decrypt is only permitted when this flag is "true".
	// Deprecated: remove no-AAD fallback path in v3.0 (same policy as XOR-IV and fallback-v1).
	MetaLegacyNoAAD         = "x-amz-meta-enc-legacy-no-aad"
	MetaObjectFormatVersion = "x-amz-meta-encryption-format-version"
	MetaObjectBindingID     = "x-amz-meta-encryption-binding-id"
	MetaMPUManifestVersion  = "x-amz-meta-encryption-mpu-manifest-version"
)

// ObjectContext is the trusted S3 identity supplied by the authenticated
// route. It is intentionally separate from mutable object metadata.
type ObjectContext struct {
	Bucket string
	Key    string
}

func (o ObjectContext) Validate() error {
	if o.Bucket == "" || len(o.Bucket) > 63 {
		return fmt.Errorf("invalid object bucket")
	}
	if o.Key == "" || len(o.Key) > 1024 {
		return fmt.Errorf("invalid object key")
	}
	return nil
}

type aadDomain string

const (
	aadBufferedV2       aadDomain = "s3eg/buffered/v2"
	aadChunkedV2Data    aadDomain = "s3eg/chunked/v2/data"
	aadChunkedV2Trailer aadDomain = "s3eg/chunked/v2/trailer"
	aadMPUV2Chunk       aadDomain = "s3eg/mpu/v2/chunk"
	aadMPUV2Manifest    aadDomain = "s3eg/mpu/v2/manifest"
)

func buildObjectAAD(domain aadDomain, object ObjectContext, bindingID []byte, fields ...uint64) ([]byte, error) {
	if err := object.Validate(); err != nil {
		return nil, err
	}
	switch domain {
	case aadBufferedV2, aadChunkedV2Data, aadChunkedV2Trailer, aadMPUV2Chunk, aadMPUV2Manifest:
	default:
		return nil, fmt.Errorf("unsupported AAD domain %q", domain)
	}
	if len(bindingID) != 16 {
		return nil, fmt.Errorf("binding ID must be exactly 16 bytes")
	}
	if len(fields) > 65535 {
		return nil, fmt.Errorf("AAD field count exceeds uint16")
	}
	var out bytes.Buffer
	out.WriteString("S3EGAAD\x00")
	_ = binary.Write(&out, binary.BigEndian, uint16(1))
	writeBytes := func(value []byte) error {
		return writeLengthPrefixed(&out, value)
	}
	if err := writeBytes([]byte(domain)); err != nil {
		return nil, err
	}
	if err := writeBytes([]byte(object.Bucket)); err != nil {
		return nil, err
	}
	if err := writeBytes([]byte(object.Key)); err != nil {
		return nil, err
	}
	if err := writeBytes(bindingID); err != nil {
		return nil, err
	}
	_ = binary.Write(&out, binary.BigEndian, uint16(len(fields))) // #nosec G115 -- field count was checked above
	for _, field := range fields {
		_ = binary.Write(&out, binary.BigEndian, field)
	}
	return out.Bytes(), nil
}

func newObjectBindingID() ([]byte, error) {
	bindingID := make([]byte, 16)
	if _, err := rand.Read(bindingID); err != nil {
		return nil, fmt.Errorf("generate binding ID: %w", err)
	}
	return bindingID, nil
}

func parseObjectBindingID(value string) ([]byte, error) {
	bindingID, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(bindingID) != 16 || base64.RawURLEncoding.EncodeToString(bindingID) != value {
		return nil, fmt.Errorf("invalid encryption binding ID")
	}
	return bindingID, nil
}

// EncryptionEngine provides encryption and decryption functionality.
type EncryptionEngine interface {
	// Encrypt encrypts data from the reader and returns an encrypted reader
	// along with encryption metadata.
	Encrypt(ctx context.Context, object ObjectContext, reader io.Reader, metadata map[string]string) (io.Reader, map[string]string, error)

	// Decrypt decrypts data from the reader using the provided metadata
	// and returns a decrypted reader along with updated metadata.
	Decrypt(ctx context.Context, object ObjectContext, reader io.Reader, metadata map[string]string) (io.Reader, map[string]string, error)

	// DecryptRange decrypts a specific byte range from the reader, returning plaintext
	// bounded by the requested plaintext range [plaintextStart, plaintextEnd].
	// Efficiently handles chunked sources by seeking within the encrypted stream.
	DecryptRange(ctx context.Context, object ObjectContext, reader io.Reader, metadata map[string]string, plaintextStart, plaintextEnd int64) (io.Reader, map[string]string, error)

	AuthenticateChunkedTrailer(ctx context.Context, object ObjectContext, trailer io.Reader, metadata map[string]string, ciphertextSize int64) (ChunkedObjectInfo, error)

	// IsEncrypted checks if the metadata indicates the object is encrypted.
	IsEncrypted(metadata map[string]string) bool

	// PreferredAlgorithm returns the preferred encryption algorithm for new objects.
	PreferredAlgorithm() string
}

type MPUManifestEngine interface {
	EncryptMPUManifest(context.Context, ObjectContext, [16]byte, []byte) ([]byte, map[string]string, error)
	DecryptMPUManifest(context.Context, ObjectContext, [16]byte, []byte, map[string]string) ([]byte, error)
}

func EncryptMPUManifest(ctx context.Context, e EncryptionEngine, object ObjectContext, bindingID [16]byte, plaintext []byte) ([]byte, map[string]string, error) {
	m, ok := e.(MPUManifestEngine)
	if !ok {
		return nil, nil, fmt.Errorf("mpu manifest crypto unavailable")
	}
	return m.EncryptMPUManifest(ctx, object, bindingID, plaintext)
}
func DecryptMPUManifest(ctx context.Context, e EncryptionEngine, object ObjectContext, bindingID [16]byte, ciphertext []byte, metadata map[string]string) ([]byte, error) {
	m, ok := e.(MPUManifestEngine)
	if !ok {
		return nil, fmt.Errorf("mpu manifest crypto unavailable")
	}
	return m.DecryptMPUManifest(ctx, object, bindingID, ciphertext, metadata)
}

// APIExpandedMetadata returns the metadata view needed for API classification.
// It expands aliases and, when configured, decrypts the protected metadata blob.
func (e *engine) APIExpandedMetadata(metadata map[string]string) (map[string]string, error) {
	expanded, err := e.expandMetadataForCrypto(metadata)
	if err != nil {
		return nil, err
	}
	blobKey := MetaEncryptedMetadata
	if blob := expanded[MetaEncryptedMetadataCompact]; blob != "" {
		blobKey = MetaEncryptedMetadataCompact
	}
	if blob := expanded[blobKey]; blob != "" && e.metadataKey != nil {
		fallback := expanded[MetaFallbackVersion] == "3"
		format, binding := expanded[MetaObjectFormatVersion], expanded[MetaObjectBindingID]
		protected, err := e.decryptMetadata(blob)
		if err != nil {
			return nil, fmt.Errorf("decrypt metadata: %w", err)
		}
		for key, value := range protected {
			expanded[key] = value
		}
		if fallback {
			if format != "buffered-fallback-v2" || protected[MetaObjectFormatVersion] != "buffered-v2" || protected[MetaObjectBindingID] != binding {
				return nil, fmt.Errorf("fallback-v2: sealed header identity mismatch")
			}
			expanded[MetaObjectFormatVersion] = format
		}
		delete(expanded, blobKey)
	}
	return expanded, nil
}

// engine implements the EncryptionEngine interface.
// Argon2idConfig holds operator-tunable argon2id KDF parameters.
//
// Recommended production values (OWASP 2024):
//
//	Time    = 2
//	Memory  = 19456  (19 MiB)
//	Threads = 1
//
// These are the minimums; operators may raise them for higher attack cost.
type Argon2idConfig struct {
	Time    uint32
	Memory  uint32 // KiB
	Threads uint8
}

type engine struct {
	password            []byte
	pbkdf2Iterations    int          // configurable, default DefaultPBKDF2Iterations
	kdfAlgorithm        KDFAlgorithm // selected KDF for new objects, default KDFAlgPBKDF2SHA256
	argon2idParams      Argon2idConfig
	preferredAlgorithm  string
	supportedAlgorithms []string
	// Chunked encryption settings
	chunkedMode bool // Enable chunked/streaming encryption mode
	chunkSize   int  // Size of each encryption chunk (default: DefaultChunkSize)
	// Provider and compaction settings
	providerProfile *ProviderProfile
	compactor       *MetadataCompactor
	// metadataExpansionOverride is test-only plumbing for deterministic
	// malformed metadata coverage; nil always uses the configured compactor.
	metadataExpansionOverride func(map[string]string) (map[string]string, error)
	// Buffer pool for reducing allocations
	bufferPool *BufferPool
	// Tracing
	tracer trace.Tracer
	// External key manager (optional)
	kmsManager KeyManager
	// Rotation state machine for drain-and-cutover tracking
	rotationState *RotationState
	// Metadata encryption key (V1.0-CRYPTO-3).
	// metadataKey is the 32-byte AES-256 key for encrypting metadata blobs.
	// metadataKeyWrapped is set when a KeyManager wraps the key at startup.
	metadataKey        []byte
	metadataKeyWrapped *KeyEnvelope
	// V1.0-OBS-1 G8: optional observer for encrypted object size distribution.
	observeEncryptedObjectBytes func(n int64)

	// allowUnmarkedNoAAD, when true, permits the no-AAD decryption fallback for
	// objects without the MetaLegacyNoAAD marker. Default false (fail-closed).
	// Used for controlled recovery windows. See V1.0-CLI-2 Phase D.
	allowUnmarkedNoAAD bool
	kdfLimits          KDFLimits
	optionErr          error
}

func (e *engine) expandMetadataForCrypto(metadata map[string]string) (map[string]string, error) {
	if e.metadataExpansionOverride != nil {
		return e.metadataExpansionOverride(metadata)
	}
	// Read aliases independently of the configured writer profile. Expand
	// even canonical-only maps so callers retain ownership of their inputs.
	return NewMetadataCompactor(ProviderAWS).ExpandMetadata(metadata)
}

// NewEngine creates a new encryption engine with the given password.
//
// The password is used to derive encryption keys using PBKDF2 with
// the default iteration count (600,000) and a random salt per object.
func NewEngine(password []byte) (EncryptionEngine, error) {
	return NewEngineWithOptions(password, "", nil)
}

// NewEngineWithOptions creates a new encryption engine with full options.
func NewEngineWithOptions(password []byte, preferredAlgorithm string, supportedAlgorithms []string) (EncryptionEngine, error) {
	return NewEngineWithProvider(password, preferredAlgorithm, supportedAlgorithms, "default")
}

// NewEngineWithProvider creates a new encryption engine with provider-specific settings.
func NewEngineWithProvider(password []byte, preferredAlgorithm string, supportedAlgorithms []string, provider string) (EncryptionEngine, error) {
	return NewEngineWithChunkingAndProvider(password, preferredAlgorithm, supportedAlgorithms, false, DefaultChunkSize, provider, DefaultPBKDF2Iterations)
}

// NewEngineWithChunking creates a new encryption engine with chunked mode support.
func NewEngineWithChunking(password []byte, preferredAlgorithm string, supportedAlgorithms []string, chunkedMode bool, chunkSize int) (EncryptionEngine, error) {
	return NewEngineWithChunkingAndProvider(password, preferredAlgorithm, supportedAlgorithms, chunkedMode, chunkSize, "default", DefaultPBKDF2Iterations)
}

// NewEngineWithChunkingAndProvider creates a new encryption engine with chunked mode and provider support.
func NewEngineWithChunkingAndProvider(password []byte, preferredAlgorithm string, supportedAlgorithms []string, chunkedMode bool, chunkSize int, provider string, pbkdf2Iterations int) (EncryptionEngine, error) {
	return NewEngineWithChunkingAndMetadataProfile(password, preferredAlgorithm, supportedAlgorithms, chunkedMode, chunkSize, provider, "", pbkdf2Iterations)
}

// NewEngineWithChunkingAndMetadataProfile preserves the legacy constructor's
// algorithm and chunk validation while selecting the metadata write strategy.
func NewEngineWithChunkingAndMetadataProfile(password []byte, preferredAlgorithm string, supportedAlgorithms []string, chunkedMode bool, chunkSize int, provider, profileMode string, pbkdf2Iterations int) (EncryptionEngine, error) {
	if len(password) == 0 {
		return nil, fmt.Errorf("encryption password cannot be empty")
	}

	if len(password) < 12 {
		return nil, fmt.Errorf("encryption password must be at least 12 characters")
	}

	// Default algorithm configuration
	if preferredAlgorithm == "" {
		preferredAlgorithm = AlgorithmAES256GCM
	}

	if len(supportedAlgorithms) == 0 {
		supportedAlgorithms = []string{AlgorithmAES256GCM, AlgorithmChaCha20Poly1305}
	}

	// Validate preferred algorithm
	if !isAlgorithmSupported(preferredAlgorithm, supportedAlgorithms) {
		return nil, fmt.Errorf("preferred algorithm %s is not in supported algorithms list", preferredAlgorithm)
	}

	// Validate and set chunk size
	if chunkSize == 0 {
		chunkSize = DefaultChunkSize
	}
	if chunkSize < MinChunkSize {
		chunkSize = MinChunkSize
	}
	if chunkSize > MaxChunkSize {
		chunkSize = MaxChunkSize
	}

	// Get provider profile and create compactor
	profile, err := ResolveMetadataProfile(provider, profileMode)
	if err != nil {
		return nil, err
	}
	compactor := NewMetadataCompactor(profile)

	// Log hardware acceleration info
	if HasAESHardwareSupport() {
		// Hardware acceleration is available (Go's crypto automatically uses it)
		// We could log this for monitoring purposes
	}

	// Copy password into a []byte slice so we can zeroize it on Close().
	// The caller's string is not modified.
	passwordBytes := make([]byte, len(password))
	copy(passwordBytes, password)

	e := &engine{
		password:         passwordBytes,
		pbkdf2Iterations: pbkdf2Iterations,
		kdfAlgorithm:     KDFAlgPBKDF2SHA256,
		argon2idParams: Argon2idConfig{
			Time:    2,
			Memory:  19456,
			Threads: 1,
		},
		preferredAlgorithm:  preferredAlgorithm,
		supportedAlgorithms: supportedAlgorithms,
		chunkedMode:         chunkedMode,
		chunkSize:           chunkSize,
		providerProfile:     profile,
		compactor:           compactor,
		bufferPool:          GetGlobalBufferPool(),
		tracer:              otel.Tracer("s3-encryption-gateway.crypto"),
		kdfLimits:           DefaultKDFLimits(),
	}
	e.maybeWireObserver()
	return e, nil
}

// SetKeyManager wires an external KeyManager into the engine for envelope encryption.
//
// Deprecated: Pass [WithKeyManager] to [NewEngineWithOpts] instead. This function
// will be removed in a future release.
func SetKeyManager(enc EncryptionEngine, manager KeyManager) {
	if e, ok := enc.(*engine); ok {
		e.kmsManager = manager
	}
}

// GetKeyManager returns the engine's configured KeyManager, or nil if no
// external KMS is configured. Used by the admin rotation handler.
func GetKeyManager(enc EncryptionEngine) KeyManager {
	if e, ok := enc.(*engine); ok {
		return e.kmsManager
	}
	return nil
}

// observeEncryptedObjectBytes is a package-level function callback for observing
// encrypted object sizes. Using a callback avoids a circular import between
// internal/crypto and internal/metrics.
var observeEncryptedObjectBytes func(n int64)

// SetEncryptedObjectSizeObserver sets the observer function for encrypted object
// size distribution (V1.0-OBS-1 G8). It is safe to call with a nil function
// — the engine will skip the call. Using a function callback avoids a
// circular import between internal/crypto and internal/metrics.
func SetEncryptedObjectSizeObserver(fn func(n int64)) {
	observeEncryptedObjectBytes = fn
}

// maybeWireObserver captures the current global observer function into this
// engine instance. New engines created before SetEncryptedObjectSizeObserver is
// called will have a nil observer; main.go wires it after engine construction.
func (e *engine) maybeWireObserver() {
	e.observeEncryptedObjectBytes = observeEncryptedObjectBytes
}

// GetRotationState returns the engine's rotation state machine. If no state
// has been set, it initialises an idle one.
func GetRotationState(enc EncryptionEngine) *RotationState {
	if e, ok := enc.(*engine); ok {
		if e.rotationState == nil {
			e.rotationState = NewRotationState()
		}
		return e.rotationState
	}
	return NewRotationState()
}

// deriveKeyWithParams derives a key using the given KDFParams.
func (e *engine) deriveKeyWithParams(salt []byte, params KDFParams) ([]byte, error) {
	if len(salt) != saltSize {
		return nil, fmt.Errorf("invalid salt size: expected %d bytes, got %d", saltSize, len(salt))
	}
	if err := ValidateKDFParams(params, e.kdfLimits); err != nil {
		return nil, err
	}

	if params.Algorithm == KDFAlgArgon2id {
		return deriveKeyArgon2id(e.password, salt, params)
	}
	key, err := pbkdf2.Key(sha256.New, string(e.password), salt, params.Iterations, aesKeySize)
	if err != nil {
		return nil, fmt.Errorf("failed to derive key with PBKDF2: %w", err)
	}
	return key, nil
}

// deriveKey derives a key for new objects using the engine's configured algorithm.
func (e *engine) deriveKey(salt []byte) ([]byte, error) {
	switch e.kdfAlgorithm {
	case KDFAlgArgon2id:
		return e.deriveKeyWithParams(salt, KDFParams{
			Algorithm: KDFAlgArgon2id,
			Time:      e.argon2idParams.Time,
			Memory:    e.argon2idParams.Memory,
			Threads:   e.argon2idParams.Threads,
		})
	default:
		return e.deriveKeyWithParams(salt, DefaultKDFParams(e.pbkdf2Iterations))
	}
}

// defaultKDFParams returns the KDFParams for newly written objects based on the
// engine's configured algorithm.
func (e *engine) defaultKDFParams() KDFParams {
	switch e.kdfAlgorithm {
	case KDFAlgArgon2id:
		return KDFParams{
			Algorithm: KDFAlgArgon2id,
			Time:      e.argon2idParams.Time,
			Memory:    e.argon2idParams.Memory,
			Threads:   e.argon2idParams.Threads,
		}
	default:
		return DefaultKDFParams(e.pbkdf2Iterations)
	}
}

// generateSalt generates a cryptographically secure random salt.
func (e *engine) generateSalt() ([]byte, error) {
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("failed to generate salt: %w", err)
	}
	return salt, nil
}

// generateNonce generates a cryptographically secure random nonce/IV.
func (e *engine) PreferredAlgorithm() string {
	return e.preferredAlgorithm
}

func (e *engine) generateNonce() ([]byte, error) {
	return e.generateNonceForAlgorithm(e.preferredAlgorithm)
}

// generateNonceForAlgorithm generates a nonce with the correct size for the algorithm.
func (e *engine) generateNonceForAlgorithm(algorithm string) ([]byte, error) {
	nonceSize, err := getNonceSize(algorithm)
	if err != nil {
		return nil, fmt.Errorf("failed to get nonce size for algorithm %s: %w", algorithm, err)
	}

	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}
	return nonce, nil
}

// createCipher creates an AES cipher for the given key.
func (e *engine) createCipher(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	return gcm, nil
}

// generateDataKey generates a random data key of the specified size.
// It is assigned to a variable so tests can temporarily replace it to
// simulate key-size mismatches.
var generateDataKey = func(size int) ([]byte, error) {
	key := make([]byte, size)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("failed to generate data key: %w", err)
	}
	return key, nil
}

// Encrypt encrypts data from the reader and returns an encrypted reader
// along with encryption metadata.
func (e *engine) Encrypt(ctx context.Context, object ObjectContext, reader io.Reader, metadata map[string]string) (io.Reader, map[string]string, error) {
	if err := object.Validate(); err != nil {
		return nil, nil, err
	}
	ctx, span := e.tracer.Start(ctx, "Crypto.Encrypt",
		trace.WithAttributes(
			attribute.String("crypto.algorithm", e.preferredAlgorithm),
			attribute.Bool("crypto.chunked", e.chunkedMode),
		),
	)
	defer span.End()

	// If chunked mode is enabled, use streaming chunked encryption
	if e.chunkedMode {
		encryptedReader, meta, err := e.encryptChunked(ctx, object, reader, metadata)
		if err != nil {
			span.SetStatus(codes.Error, err.Error())
			return nil, nil, err
		}
		span.SetStatus(codes.Ok, "")
		return encryptedReader, meta, nil
	}

	// Legacy buffered mode for backward compatibility
	// Read the plaintext first to get size and content type.
	plaintext, err := io.ReadAll(reader)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return nil, nil, fmt.Errorf("failed to read plaintext: %w", err)
	}
	originalSize := int64(len(plaintext))
	// V1.0-OBS-1 G8: observe plaintext object size distribution.
	if e.observeEncryptedObjectBytes != nil {
		e.observeEncryptedObjectBytes(originalSize)
	}

	// Extract content type from metadata
	contentType := ""
	if metadata != nil {
		contentType = metadata["Content-Type"]
	}

	// Compute original ETag from plaintext data.
	originalETag := computeETag(plaintext)

	var toEncryptReader io.Reader = bytes.NewReader(plaintext)

	// Determine algorithm to use (preferred algorithm for new encryptions)
	algorithm := e.preferredAlgorithm

	// Generate salt and nonce for this encryption
	salt, err := e.generateSalt()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate salt: %w", err)
	}

	nonce, err := e.generateNonceForAlgorithm(algorithm)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	keySize := aesKeySize
	if algorithm == AlgorithmChaCha20Poly1305 {
		keySize = chacha20KeySize
	}

	var (
		key      []byte
		envelope *KeyEnvelope
	)

	if e.kmsManager != nil {
		key, err = generateDataKey(keySize)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate data key: %w", err)
		}
		if e.rotationState != nil {
			e.rotationState.BeginWrap()
		}
		envelope, err = e.kmsManager.WrapKey(ctx, key, metadata)
		if e.rotationState != nil {
			e.rotationState.EndWrap()
		}
		if err != nil {
			zeroBytes(key)
			return nil, nil, fmt.Errorf("failed to wrap data key: %w", err)
		}
		if metadata == nil {
			metadata = make(map[string]string)
		}
		metadata[MetaKeyVersion] = fmt.Sprintf("%d", envelope.KeyVersion)
		// generateDataKey always returns exactly keySize bytes;
		// the following check is a defensive assertion.
		if len(key) != keySize {
			zeroBytes(key)
			return nil, nil, fmt.Errorf("internal: generateDataKey returned unexpected key size %d (want %d)", len(key), keySize)
		}
	} else {
		key, err = e.deriveKey(salt)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to derive key: %w", err)
		}
		// deriveKey always returns exactly aesKeySize bytes via PBKDF2;
		// the following size check is a defensive assertion only.
		if len(key) != keySize {
			zeroBytes(key)
			return nil, nil, fmt.Errorf("internal: PBKDF2 returned unexpected key size %d (want %d)", len(key), keySize)
		}
	}
	defer zeroBytes(key)

	// Prepare encryption metadata early so we can detect fallback before
	// allocating the ciphertext buffer.  This avoids encrypting the payload
	// twice when the metadata must be stored inside the object body.
	encMetadata := make(map[string]string)
	if metadata != nil {
		for k, v := range metadata {
			if !IsGatewayReservedKey(k) {
				encMetadata[k] = v
			}
		}
	}
	encMetadata[MetaEncrypted] = "true"
	bindingID, err := newObjectBindingID()
	if err != nil {
		return nil, nil, err
	}
	encMetadata[MetaObjectFormatVersion] = "buffered-v2"
	encMetadata[MetaObjectBindingID] = base64.RawURLEncoding.EncodeToString(bindingID)
	encMetadata[MetaAlgorithm] = algorithm
	encMetadata[MetaKeySalt] = encodeBase64(salt)
	encMetadata[MetaIV] = encodeBase64(nonce)
	encMetadata[MetaOriginalSize] = fmt.Sprintf("%d", originalSize)
	encMetadata[MetaOriginalETag] = originalETag
	encMetadata[MetaKDFParams] = FormatKDFParams(e.defaultKDFParams())
	if contentType != "" {
		encMetadata[MetaContentType] = contentType
	}
	stampProtectedStandard(encMetadata, metadata)
	if metadata != nil {
		// Internal callers and compatibility tests may already provide registry
		// names instead of native HTTP headers. Preserve protected values while
		// still excluding all other gateway-owned control metadata from the
		// caller-controlled envelope.
		for _, spec := range ProtectedStandardKeys() {
			if value := metadataValueFold(metadata, spec.Canonical); value != "" {
				encMetadata[spec.Canonical] = value
			}
		}
	}
	if envelope != nil {
		encMetadata[MetaKeyVersion] = fmt.Sprintf("%d", envelope.KeyVersion)
		if envelope.KeyID != "" {
			encMetadata[MetaKMSKeyID] = envelope.KeyID
		}
		if envelope.Provider != "" {
			encMetadata[MetaKMSProvider] = envelope.Provider
		}
		encMetadata[MetaWrappedKeyCiphertext] = encodeBase64(envelope.Ciphertext)
	} else if kv, ok := metadata[MetaKeyVersion]; ok && kv != "" {
		encMetadata[MetaKeyVersion] = kv
	}

	// V1.0-CRYPTO-3: encrypt metadata blob if metadata key is configured.
	// This replaces all individual encryption metadata keys with a single
	// AES-256-GCM sealed blob under MetaEncryptedMetadata.
	if e.metadataKey != nil {
		if err := e.sealMetadataBlob(encMetadata); err != nil {
			span.SetStatus(codes.Error, err.Error())
			return nil, nil, err
		}
	}

	// Check if we need fallback metadata storage before encrypting.
	if e.needsMetadataFallback(encMetadata) {
		return e.encryptWithMetadataFallback(ctx, object, plaintext, encMetadata, contentType, originalSize, originalETag, salt, nonce, key, envelope, bindingID)
	}

	// Create cipher using selected algorithm
	aeadCipher, err := createAEADCipher(algorithm, key)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create cipher for algorithm %s: %w", algorithm, err)
	}
	gcm := aeadCipher.(cipher.AEAD) // For backward compatibility with existing code

	// Read data to encrypt. Single allocation: drains the plaintext bytes.Reader directly.
	dataToEncrypt, err := io.ReadAll(toEncryptReader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read data for encryption: %w", err)
	}

	// Build AAD to bind critical metadata
	aadMeta := map[string]string{
		"Content-Type":   contentType,
		MetaKeyVersion:   metadata[MetaKeyVersion],
		MetaOriginalSize: fmt.Sprintf("%d", originalSize),
	}
	aad, err := buildObjectAAD(aadBufferedV2, object, bindingID)
	if err != nil {
		return nil, nil, err
	}
	// Debug: log AAD for troubleshooting (no raw crypto values logged).
	if debug.Enabled() {
		slog.Debug("encrypt AAD built",
			"algorithm", algorithm,
			"salt_len", len(salt),
			"iv_len", len(nonce),
			"aad_len", len(aad),
			"content_type", contentType,
			"key_version", aadMeta[MetaKeyVersion],
			"original_size", aadMeta[MetaOriginalSize],
		)
	}
	// Encrypt the data using AEAD with AAD
	ciphertext := gcm.Seal(nil, nonce, dataToEncrypt, aad)

	// Debug: log encryption info for troubleshooting (no raw crypto material logged).
	if debug.Enabled() && len(ciphertext) > 0 {
		slog.Debug("encrypt complete",
			"ciphertext_len", len(ciphertext),
			"salt_len", len(salt),
			"iv_len", len(nonce),
		)
	}

	// Create encrypted reader from ciphertext
	encryptedReader := bytes.NewReader(ciphertext)

	// Compact metadata according to provider profile
	compactedMetadata, err := e.compactor.CompactMetadata(encMetadata)
	if err != nil {
		span.SetStatus(codes.Error, err.Error())
		return nil, nil, fmt.Errorf("failed to compact metadata: %w", err)
	}

	span.SetStatus(codes.Ok, "")
	return encryptedReader, compactedMetadata, nil
}

// EncryptMPUManifest seals the manifest with its own AAD domain. It is kept
// separate from Encrypt so a companion can never be confused with a normal
// buffered object.
func (e *engine) EncryptMPUManifest(ctx context.Context, object ObjectContext, bindingID [16]byte, plaintext []byte) ([]byte, map[string]string, error) {
	if err := object.Validate(); err != nil {
		return nil, nil, err
	}
	if bindingID == [16]byte{} {
		return nil, nil, fmt.Errorf("mpu manifest: binding ID is required")
	}
	if e.kmsManager != nil {
		return e.encryptEnvelopeMPUManifest(ctx, object, bindingID, plaintext)
	}
	algorithm := e.preferredAlgorithm
	salt, err := e.generateSalt()
	if err != nil {
		return nil, nil, err
	}
	nonce, err := e.generateNonceForAlgorithm(algorithm)
	if err != nil {
		return nil, nil, err
	}
	key, err := e.deriveKey(salt)
	if err != nil {
		return nil, nil, err
	}
	defer zeroBytes(key)
	aead, err := createAEADCipher(algorithm, key)
	if err != nil {
		return nil, nil, err
	}
	aad, err := buildObjectAAD(aadMPUV2Manifest, object, bindingID[:])
	if err != nil {
		return nil, nil, err
	}
	meta := map[string]string{MetaEncrypted: "true", MetaMPUManifestVersion: "2", MetaObjectFormatVersion: "mpu-manifest-v2", MetaObjectBindingID: base64.RawURLEncoding.EncodeToString(bindingID[:]), MetaAlgorithm: algorithm, MetaKeySalt: encodeBase64(salt), MetaIV: encodeBase64(nonce), MetaKDFParams: FormatKDFParams(e.defaultKDFParams())}
	return aead.Seal(nil, nonce, plaintext, aad), meta, nil
}

func (e *engine) DecryptMPUManifest(ctx context.Context, object ObjectContext, bindingID [16]byte, ciphertext []byte, metadata map[string]string) ([]byte, error) {
	if err := object.Validate(); err != nil {
		return nil, err
	}
	if bindingID == [16]byte{} {
		return nil, fmt.Errorf("mpu manifest: binding ID is required")
	}
	expanded, err := e.expandMetadataForCrypto(metadata)
	if err != nil {
		return nil, err
	}
	if expanded[MetaObjectFormatVersion] == "mpu-manifest-v3" || expanded[MetaMPUManifestVersion] == "3" {
		return e.decryptEnvelopeMPUManifest(ctx, object, bindingID, ciphertext, expanded)
	}
	if expanded[MetaObjectFormatVersion] != "mpu-manifest-v2" || expanded[MetaMPUManifestVersion] != "2" {
		return nil, fmt.Errorf("mpu manifest: missing v2 marker")
	}
	declared, err := parseObjectBindingID(expanded[MetaObjectBindingID])
	if err != nil || !bytes.Equal(declared, bindingID[:]) {
		return nil, fmt.Errorf("mpu manifest: binding mismatch")
	}
	salt, err := decodeBase64(expanded[MetaKeySalt])
	if err != nil {
		return nil, err
	}
	nonce, err := decodeBase64(expanded[MetaIV])
	if err != nil {
		return nil, err
	}
	params, err := ParseKDFParams(expanded[MetaKDFParams])
	if err != nil {
		return nil, err
	}
	key, err := e.deriveKeyWithParams(salt, params)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(key)
	aead, err := createAEADCipher(expanded[MetaAlgorithm], key)
	if err != nil {
		return nil, err
	}
	aad, err := buildObjectAAD(aadMPUV2Manifest, object, bindingID[:])
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("mpu manifest: authentication failed: %w", err)
	}
	return plain, nil
}

// Decrypt decrypts data from the reader using the provided metadata
// and returns a decrypted reader along with updated metadata.
func (e *engine) Decrypt(ctx context.Context, object ObjectContext, reader io.Reader, metadata map[string]string) (io.Reader, map[string]string, error) {
	if err := object.Validate(); err != nil {
		return nil, nil, err
	}
	ctx, span := e.tracer.Start(ctx, "Crypto.Decrypt",
		trace.WithAttributes(
			attribute.Bool("crypto.chunked", e.IsEncrypted(metadata) && isChunkedFormat(metadata)),
		),
	)
	defer span.End()
	if !e.IsEncrypted(metadata) {
		// Not encrypted, return as-is
		return reader, metadata, nil
	}

	// Expand compacted metadata first
	expandedMetadata, err := e.expandMetadataForCrypto(metadata)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to expand metadata: %w", err)
	}

	// Presence restricts legacy prefix controls even if no key can open the blob;
	// it is not evidence that the blob was authenticated.
	fallbackFormat := expandedMetadata[MetaObjectFormatVersion]
	fallbackBinding := expandedMetadata[MetaObjectBindingID]
	bufferedFallback := expandedMetadata[MetaFallbackVersion] == "3"
	_, headerBlobPresent := metadataValue(expandedMetadata, MetaEncryptedMetadata)
	if !headerBlobPresent {
		_, headerBlobPresent = metadataValue(expandedMetadata, MetaEncryptedMetadataCompact)
	}
	// V1.0-CRYPTO-3: decrypt encrypted metadata blob if metadata key is configured.
	if e.metadataKey != nil {
		blobKey := MetaEncryptedMetadata
		if _, ok := expandedMetadata[MetaEncryptedMetadataCompact]; ok {
			blobKey = MetaEncryptedMetadataCompact
		}
		if blob, ok := expandedMetadata[blobKey]; ok && blob != "" {
			decryptedMeta, err := e.decryptMetadata(blob)
			if err != nil {
				return nil, nil, fmt.Errorf("decrypt metadata: %w", err)
			}
			for k, v := range decryptedMeta {
				expandedMetadata[k] = v
			}
			if bufferedFallback {
				if decryptedMeta[MetaObjectFormatVersion] != "buffered-v2" || decryptedMeta[MetaObjectBindingID] != fallbackBinding || fallbackFormat != "buffered-fallback-v2" {
					return nil, nil, fmt.Errorf("fallback-v2: sealed header identity mismatch")
				}
				expandedMetadata[MetaObjectFormatVersion] = fallbackFormat
			}
			delete(expandedMetadata, blobKey)
		}
		if IsEncryptedMetadata(expandedMetadata) {
			// The metadata key intentionally seals the encryption marker too.
			// Expose it to the rest of Decrypt after authenticating the blob so
			// the object follows the encrypted branch with empty/non-empty blobs.
			expandedMetadata[MetaEncrypted] = "true"
		}
	}
	// Check if this is fallback mode (metadata stored in object body). This is
	// intentionally after expansion because fallback headers may be compacted.
	if e.isFallbackMode(expandedMetadata) {
		if expandedMetadata[MetaFallbackVersion] == "3" {
			if expandedMetadata[MetaObjectFormatVersion] != "buffered-fallback-v2" {
				return nil, nil, fmt.Errorf("fallback-v2: unsupported or missing bound format marker")
			}
			if _, parseErr := parseObjectBindingID(expandedMetadata[MetaObjectBindingID]); parseErr != nil {
				return nil, nil, parseErr
			}
		}
		if expandedMetadata[MetaFallbackVersion] == "2" {
			return e.decryptFallbackV2WithProvenance(ctx, object, reader, expandedMetadata, headerBlobPresent)
		}
		return e.decryptWithMetadataFallback(ctx, object, reader, expandedMetadata)
	}
	if marker := expandedMetadata[MetaObjectFormatVersion]; marker != "" && marker != "buffered-v2" && marker != "chunked-v2" {
		return nil, nil, fmt.Errorf("unsupported encryption format version %q", marker)
	}
	if expandedMetadata[MetaObjectFormatVersion] == "buffered-v2" {
		if isChunkedFormat(expandedMetadata) {
			return nil, nil, fmt.Errorf("buffered-v2 format marker cannot use chunked metadata")
		}
		if _, err := parseObjectBindingID(expandedMetadata[MetaObjectBindingID]); err != nil {
			return nil, nil, err
		}
	}
	if expandedMetadata[MetaObjectFormatVersion] == "chunked-v2" {
		if !isChunkedFormat(expandedMetadata) {
			return nil, nil, fmt.Errorf("chunked-v2 format marker requires chunked metadata")
		}
		if _, err := parseObjectBindingID(expandedMetadata[MetaObjectBindingID]); err != nil {
			return nil, nil, err
		}
	}

	// Check if this is chunked format
	if isChunkedFormat(expandedMetadata) {
		if version, versionErr := ChunkedFormatVersion(expandedMetadata); versionErr != nil {
			return nil, nil, versionErr
		} else if version == ChunkedFormatV2 {
			// Terminal AEAD is constructed below and passed to the stream reader.
		}
		return e.decryptChunked(ctx, object, reader, expandedMetadata)
	}

	// Legacy buffered mode for backward compatibility

	salt, err := decodeBase64(expandedMetadata[MetaKeySalt])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode salt: %w", err)
	}

	iv, err := decodeBase64(expandedMetadata[MetaIV])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode IV: %w", err)
	}

	algorithm := expandedMetadata[MetaAlgorithm]
	if algorithm == "" {
		algorithm = AlgorithmAES256GCM
	}
	if !isAlgorithmSupported(algorithm, e.supportedAlgorithms) {
		return nil, nil, fmt.Errorf("unsupported algorithm %s (not in supported list)", algorithm)
	}

	keySize := aesKeySize
	if algorithm == AlgorithmChaCha20Poly1305 {
		keySize = chacha20KeySize
	}

	var key []byte

	if e.kmsManager != nil && expandedMetadata[MetaWrappedKeyCiphertext] != "" {
		wrappedKeyB64 := expandedMetadata[MetaWrappedKeyCiphertext]
		ciphertext, err := decodeBase64(wrappedKeyB64)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to decode wrapped data key (length=%d): %w", len(wrappedKeyB64), err)
		}
		env := &KeyEnvelope{
			KeyID:      expandedMetadata[MetaKMSKeyID],
			KeyVersion: parseKeyVersion(expandedMetadata[MetaKeyVersion]),
			Provider:   expandedMetadata[MetaKMSProvider],
			Ciphertext: ciphertext,
		}
		// Validate that we have the required fields
		if env.KeyID == "" {
			return nil, nil, fmt.Errorf("failed to unwrap data key: KMS key ID is missing from metadata")
		}
		if len(env.Ciphertext) == 0 {
			return nil, nil, fmt.Errorf("failed to unwrap data key: wrapped key ciphertext is empty")
		}
		// Validate wrapped key size. The acceptable range depends on the KEK algorithm:
		//   - AES key-wrap (RFC 3394):  plaintext + 8 bytes (e.g. 40 bytes for a 32-byte DEK)
		//   - RSA-OAEP (2048-bit key):  256 bytes
		//   - RSA-OAEP (4096-bit key):  512 bytes
		//   - RSA-OAEP (8192-bit key):  1024 bytes
		// The upper bound of 1024 covers RSA keys up to 8192 bits; anything larger
		// is rejected as likely corrupted metadata. The lower bound of 32 ensures
		// we always have at least enough bytes to attempt an AES or RSA unwrap.
		if len(env.Ciphertext) < 32 || len(env.Ciphertext) > 1024 {
			return nil, nil, fmt.Errorf("failed to unwrap data key: wrapped key ciphertext has unexpected size %d bytes (expected 32-1024 bytes)", len(env.Ciphertext))
		}
		key, err = e.kmsManager.UnwrapKey(ctx, env, expandedMetadata)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to unwrap data key (keyID=%s, provider=%s, keyVersion=%d, wrappedKeySize=%d): %w", env.KeyID, env.Provider, env.KeyVersion, len(env.Ciphertext), err)
		}
		// Validate unwrapped key size
		if len(key) != keySize {
			return nil, nil, fmt.Errorf("failed to unwrap data key: KMS returned key of size %d, expected %d", len(key), keySize)
		}
	} else {
		// Read KDF params; absent -> legacy 100k PBKDF2.
		kdfParams, err := ParseKDFParams(expandedMetadata[MetaKDFParams])
		if err != nil {
			return nil, nil, fmt.Errorf("failed to parse KDF params: %w", err)
		}
		key, err = e.deriveKeyWithParams(salt, kdfParams)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to derive key: %w", err)
		}
		// deriveKey always returns exactly aesKeySize bytes via PBKDF2;
		// the following size check is a defensive assertion only.
		if len(key) != keySize {
			zeroBytes(key)
			return nil, nil, fmt.Errorf("internal: PBKDF2 returned unexpected key size %d (want %d)", len(key), keySize)
		}
	}
	defer zeroBytes(key)

	aeadCipher, err := createAEADCipher(algorithm, key)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create cipher for algorithm %s: %w", algorithm, err)
	}
	gcm := aeadCipher.(cipher.AEAD)

	// Read all encrypted data (current implementation is buffered)
	ciphertext, err := io.ReadAll(reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read encrypted data: %w", err)
	}
	// Debug: log decryption parameters (no raw crypto values logged).
	if debug.Enabled() {
		slog.Debug("decrypt starting",
			"ciphertext_len", len(ciphertext),
			"algorithm", algorithm,
			"has_salt", expandedMetadata[MetaKeySalt] != "",
			"has_iv", expandedMetadata[MetaIV] != "",
		)
	}

	// Build AAD from expanded metadata.
	// We MUST use only MetaContentType (the value stored at encryption time).
	// Do NOT fall back to expandedMetadata["Content-Type"]: the S3 backend
	// may inject a non-empty Content-Type (e.g. "application/octet-stream")
	// that was never included in the AAD during encryption, causing AEAD
	// authentication to fail.  If MetaContentType is absent, the object was
	// encrypted with contentType="" and we reconstruct that exact AAD.
	contentType := expandedMetadata[MetaContentType]
	aadMeta := map[string]string{
		MetaKeyVersion:   expandedMetadata[MetaKeyVersion],
		MetaOriginalSize: expandedMetadata[MetaOriginalSize],
		"Content-Type":   contentType,
	}
	var aad []byte
	if expandedMetadata[MetaObjectFormatVersion] == "buffered-v2" {
		bindingID, bindingErr := parseObjectBindingID(expandedMetadata[MetaObjectBindingID])
		if bindingErr != nil {
			return nil, nil, bindingErr
		}
		aad, err = buildObjectAAD(aadBufferedV2, object, bindingID)
	} else {
		aad, err = buildAAD(algorithm, salt, iv, aadMeta)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("failed to build AAD: %w", err)
	}
	// Debug: log AAD for troubleshooting (no raw crypto values logged).
	if debug.Enabled() {
		slog.Debug("decrypt AAD built",
			"algorithm", algorithm,
			"salt_len", len(salt),
			"iv_len", len(iv),
			"aad_len", len(aad),
			"content_type", aadMeta["Content-Type"],
			"key_version", aadMeta[MetaKeyVersion],
			"original_size", aadMeta[MetaOriginalSize],
		)
	}

	// Attempt decrypt with current key and AAD (new length-prefixed format)
	plaintext, openErr := gcm.Open(nil, iv, ciphertext, aad)
	if openErr != nil {
		if expandedMetadata[MetaObjectFormatVersion] == "buffered-v2" {
			return nil, nil, fmt.Errorf("failed to decrypt buffered-v2 object: %w", openErr)
		}
		// Backward compatibility: try legacy pipe-delimited AAD format
		// for objects created before V1.0-SEC-H01.
		aadLegacy := buildAADLegacy(algorithm, salt, iv, aadMeta)
		if pt, err2 := gcm.Open(nil, iv, ciphertext, aadLegacy); err2 == nil {
			plaintext = pt
			openErr = nil
		}
	}
	if openErr != nil {
		// Backward compatibility: try without AAD only for explicitly
		// marked legacy objects. This prevents an attacker with backend
		// write access from bypassing the AAD integrity check by
		// tampering with metadata.
		if expandedMetadata[MetaLegacyNoAAD] == "true" || e.allowUnmarkedNoAAD {
			if pt, err2 := gcm.Open(nil, iv, ciphertext, nil); err2 == nil {
				plaintext = pt
				openErr = nil
			}
		}
	}

	if openErr != nil {
		return nil, nil, fmt.Errorf("failed to decrypt data (algorithm=%s, keySize=%d, ivSize=%d, ciphertextSize=%d): %w", algorithm, len(key), len(iv), len(ciphertext), openErr)
	}

	var finalReader io.Reader = bytes.NewReader(plaintext)

	// Restore protected standard headers through the shared registry view.
	decMetadata := plaintextMetadataView(expandedMetadata, -1, expandedMetadata[MetaOriginalETag])

	// Restore original size if available
	// The ciphertext was just read, so its length is more authoritative than
	// persisted size metadata. Legacy AEAD adds one authentication tag; using
	// the stored value here can make HTTP advertise ciphertext bytes alongside
	// a plaintext body (BuildKit then reports a 16-byte short read).
	if len(ciphertext) > gcm.Overhead() {
		decMetadata["Content-Length"] = strconv.Itoa(len(ciphertext) - gcm.Overhead())
	} else if originalSize, ok := expandedMetadata[MetaOriginalSize]; ok {
		decMetadata["Content-Length"] = originalSize
	}

	// Preserve the stored opaque ETag; the API response layer serializes it as
	// an HTTP entity-tag when emitting a response.
	if originalETag, ok := expandedMetadata[MetaOriginalETag]; ok {
		decMetadata["ETag"] = originalETag
	}

	return finalReader, decMetadata, nil
}

// encryptChunked implements streaming chunked encryption.
func (e *engine) encryptChunked(ctx context.Context, object ObjectContext, reader io.Reader, metadata map[string]string) (io.Reader, map[string]string, error) {
	// Extract content type from metadata (no pre-read required).
	contentType := ""
	if metadata != nil {
		contentType = metadata["Content-Type"]
	}

	// Attempt to get original size and ETag from metadata set by the caller
	// (e.g., the handler populates these from HTTP headers).  When they are
	// absent we omit them rather than reading the entire source into memory.
	var originalSize int64
	if metadata != nil {
		if cl := metadata["Content-Length"]; cl != "" {
			if v, err := strconv.ParseInt(cl, 10, 64); err == nil {
				originalSize = v
			}
		} else if cl := metadata["x-amz-meta-original-content-length"]; cl != "" {
			if v, err := strconv.ParseInt(cl, 10, 64); err == nil {
				originalSize = v
			}
		}
	}
	// V1.0-OBS-1 G8: observe plaintext object size distribution when known.
	if e.observeEncryptedObjectBytes != nil && originalSize > 0 {
		e.observeEncryptedObjectBytes(originalSize)
	}
	originalETag := ""
	if metadata != nil {
		originalETag = metadata["ETag"]
	}

	// Prepare encryption metadata to check size
	encMetadata := make(map[string]string)
	if metadata != nil {
		for k, v := range metadata {
			if !IsGatewayReservedKey(k) {
				encMetadata[k] = v
			}
		}
	}
	// Add basic encryption markers for size check
	encMetadata[MetaEncrypted] = "true"
	encMetadata[MetaAlgorithm] = e.preferredAlgorithm
	if originalSize > 0 {
		encMetadata[MetaOriginalSize] = fmt.Sprintf("%d", originalSize)
	}
	if originalETag != "" {
		encMetadata[MetaOriginalETag] = originalETag
	}
	if contentType != "" {
		encMetadata[MetaContentType] = contentType
	}
	stampProtectedStandard(encMetadata, metadata)
	if metadata != nil {
		for _, spec := range ProtectedStandardKeys() {
			if value := metadataValueFold(metadata, spec.Canonical); value != "" {
				encMetadata[spec.Canonical] = value
			}
		}
	}
	// Add chunked-specific metadata
	encMetadata[MetaChunkedFormat] = "true"
	bindingID, err := newObjectBindingID()
	if err != nil {
		return nil, nil, err
	}
	encMetadata[MetaObjectFormatVersion] = "chunked-v2"
	encMetadata[MetaObjectBindingID] = base64.RawURLEncoding.EncodeToString(bindingID)
	encMetadata[MetaChunkSize] = fmt.Sprintf("%d", e.chunkSize)

	// Determine algorithm to use
	algorithm := e.preferredAlgorithm

	// Generate salt and base IV for this encryption
	salt, err := e.generateSalt()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate salt: %w", err)
	}

	baseIV, err := e.generateNonceForAlgorithm(algorithm)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate base IV: %w", err)
	}

	keySize := aesKeySize
	if algorithm == AlgorithmChaCha20Poly1305 {
		keySize = chacha20KeySize
	}

	var (
		key      []byte
		envelope *KeyEnvelope
	)

	if e.kmsManager != nil {
		key, err = generateDataKey(keySize)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate data key: %w", err)
		}
		if e.rotationState != nil {
			e.rotationState.BeginWrap()
		}
		envelope, err = e.kmsManager.WrapKey(ctx, key, metadata)
		if e.rotationState != nil {
			e.rotationState.EndWrap()
		}
		if err != nil {
			zeroBytes(key)
			return nil, nil, fmt.Errorf("failed to wrap data key: %w", err)
		}
		if metadata == nil {
			metadata = make(map[string]string)
		}
		metadata[MetaKeyVersion] = fmt.Sprintf("%d", envelope.KeyVersion)
		// generateDataKey always returns exactly keySize bytes;
		// the following check is a defensive assertion.
		if len(key) != keySize {
			zeroBytes(key)
			return nil, nil, fmt.Errorf("internal: generateDataKey returned unexpected key size %d (want %d)", len(key), keySize)
		}
	} else {
		key, err = e.deriveKey(salt)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to derive key: %w", err)
		}
		// deriveKey always returns exactly aesKeySize bytes via PBKDF2;
		// the following size check is a defensive assertion only.
		if len(key) != keySize {
			zeroBytes(key)
			return nil, nil, fmt.Errorf("internal: PBKDF2 returned unexpected key size %d (want %d)", len(key), keySize)
		}
	}
	defer zeroBytes(key)

	// Create cipher using selected algorithm
	aeadCipher, err := createAEADCipher(algorithm, key)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create cipher for algorithm %s: %w", algorithm, err)
	}
	aead := aeadCipher.(cipher.AEAD)

	// Create chunked encrypt reader directly from the source stream.
	// No io.ReadAll — memory usage is bounded by the chunk pipeline.
	terminalBlock, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create terminal cipher: %w", err)
	}
	terminalAEAD, err := cipher.NewGCM(terminalBlock)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create terminal AEAD: %w", err)
	}
	chunkedReader, manifest, err := newChunkedEncryptReaderV2Bound(ctx, reader, aead, baseIV, e.chunkSize, e.bufferPool, terminalAEAD, object, bindingID)
	if err != nil {
		return nil, nil, err
	}

	// Encode manifest for storage
	manifestEncoded, err := encodeManifest(manifest)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to encode manifest: %w", err)
	}

	// Prepare encryption metadata
	if metadata != nil {
		// Copy caller metadata but do not allow caller-supplied gateway keys to
		// override the values stamped above.
		for k, v := range metadata {
			if !IsGatewayReservedKey(k) {
				encMetadata[k] = v
			}
		}
	}

	// Add chunked encryption markers
	encMetadata[MetaEncrypted] = "true"
	encMetadata[MetaChunkedFormat] = "true"
	encMetadata[MetaAlgorithm] = algorithm
	encMetadata[MetaKeySalt] = encodeBase64(salt)
	encMetadata[MetaIV] = encodeBase64(baseIV)
	encMetadata[MetaChunkSize] = fmt.Sprintf("%d", e.chunkSize)
	encMetadata[MetaManifest] = manifestEncoded
	encMetadata[MetaIVDerivation] = "hkdf-sha256"
	encMetadata[MetaKDFParams] = FormatKDFParams(e.defaultKDFParams())
	if originalETag != "" {
		encMetadata[MetaOriginalETag] = originalETag
	}
	if originalSize > 0 {
		encMetadata[MetaOriginalSize] = fmt.Sprintf("%d", originalSize)
	}
	// Note: MetaChunkCount is NOT set here because manifest.ChunkCount is 0 at this point
	// (it only gets incremented during encryption). ChunkCount can be calculated during
	// decryption from the encrypted object size and chunk size, or from the manifest if needed.
	// Some S3 implementations reject metadata with value "0", so we omit it.
	if envelope != nil {
		encMetadata[MetaKeyVersion] = fmt.Sprintf("%d", envelope.KeyVersion)
		if envelope.KeyID != "" {
			encMetadata[MetaKMSKeyID] = envelope.KeyID
		}
		if envelope.Provider != "" {
			encMetadata[MetaKMSProvider] = envelope.Provider
		}
		encMetadata[MetaWrappedKeyCiphertext] = encodeBase64(envelope.Ciphertext)
	} else if kv, ok := metadata[MetaKeyVersion]; ok && kv != "" {
		encMetadata[MetaKeyVersion] = kv
	}
	if e.metadataKey != nil {
		structural := map[string]string{
			MetaChunkedFormat:       encMetadata[MetaChunkedFormat],
			MetaObjectFormatVersion: encMetadata[MetaObjectFormatVersion],
			MetaObjectBindingID:     encMetadata[MetaObjectBindingID],
			MetaChunkSize:           encMetadata[MetaChunkSize],
			MetaManifest:            encMetadata[MetaManifest],
		}
		if err := e.sealMetadataBlob(encMetadata); err != nil {
			return nil, nil, err
		}
		for key, value := range structural {
			if value != "" {
				encMetadata[key] = value
			}
		}
	}

	// Compact metadata according to provider profile
	compactedMetadata, err := e.compactor.CompactMetadata(encMetadata)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to compact metadata: %w", err)
	}
	if e.providerProfile.ValidateMetadataSize(persistedMetadataEnvelope(compactedMetadata)) != nil {
		return e.chunkedFallbackFromFinal(chunkedReader, encMetadata)
	}

	return chunkedReader, compactedMetadata, nil
}

// persistedMetadataEnvelope mirrors the encrypted write projection: native
// standard headers and transport-only fields are not persisted as metadata.
func persistedMetadataEnvelope(metadata map[string]string) map[string]string {
	out := make(map[string]string, len(metadata))
	for k, v := range metadata {
		if objectmeta.IsStandard(k) || strings.EqualFold(k, "content-length") || strings.EqualFold(k, "etag") || strings.EqualFold(k, "last-modified") {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(k), "x-amz-meta-") {
			k = "x-amz-meta-" + k
		}
		out[k] = v
	}
	return out
}

// The reader has not consumed source bytes yet. Its manifest, encryption
// controls and sealed blob are final, so fallback can prepend the existing
// metadata representation without another encryption pass or key wrap.
func (e *engine) chunkedFallbackFromFinal(reader io.Reader, full map[string]string) (io.Reader, map[string]string, error) {
	encoded, err := encodeMetadataToJSON(full)
	if err != nil {
		return nil, nil, err
	}
	if len(encoded) > MaxFallbackPrefixBytes-4 {
		return nil, nil, ErrMetadataTooLarge
	}
	framing, err := checkedLengthPrefix(uint64(len(encoded)))
	if err != nil {
		return nil, nil, err
	}
	headers := make(map[string]string, len(full)+2)
	for k, v := range full {
		headers[k] = v
	}
	headers[MetaFallbackMode] = "true"
	headers[MetaFallbackVersion] = "2"
	// Keep all structural, control, protected and sealed fields. Only ordinary
	// user metadata is redundant with the prefix and may be removed.
	var ordinary []string
	for k := range headers {
		if strings.HasPrefix(strings.ToLower(k), "x-amz-meta-") && !IsGatewayReservedKey(k) {
			ordinary = append(ordinary, k)
		}
	}
	sort.Slice(ordinary, func(i, j int) bool {
		a, b := ordinary[i], ordinary[j]
		if len(a)+len(headers[a]) == len(b)+len(headers[b]) {
			return a < b
		}
		return len(a)+len(headers[a]) > len(b)+len(headers[b])
	})
	for {
		compacted, err := e.compactor.CompactMetadata(headers)
		if err != nil {
			return nil, nil, err
		}
		if err = e.providerProfile.ValidateMetadataSize(persistedMetadataEnvelope(compacted)); err == nil {
			return io.MultiReader(bytes.NewReader(framing[:]), bytes.NewReader(encoded), reader), compacted, nil
		} else if len(ordinary) == 0 {
			return nil, nil, err
		}
		delete(headers, ordinary[0])
		ordinary = ordinary[1:]
	}
}

// encryptChunkedWithMetadataFallback encrypts chunked data with metadata stored in object body
func (e *engine) encryptChunkedWithMetadataFallback(ctx context.Context, object ObjectContext, reader io.Reader, fullMetadata map[string]string, contentType string, originalSize int64, originalETag string, bindingID []byte) (io.Reader, map[string]string, error) {
	// Generate encryption parameters
	salt, err := e.generateSalt()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate salt: %w", err)
	}

	baseIV, err := e.generateNonce()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate base IV: %w", err)
	}

	algorithm := e.preferredAlgorithm

	keySize := aesKeySize
	if algorithm == AlgorithmChaCha20Poly1305 {
		keySize = chacha20KeySize
	}

	var (
		key      []byte
		envelope *KeyEnvelope
	)

	if e.kmsManager != nil {
		key, err = generateDataKey(keySize)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate data key: %w", err)
		}
		if e.rotationState != nil {
			e.rotationState.BeginWrap()
		}
		envelope, err = e.kmsManager.WrapKey(ctx, key, fullMetadata)
		if e.rotationState != nil {
			e.rotationState.EndWrap()
		}
		if err != nil {
			zeroBytes(key)
			return nil, nil, fmt.Errorf("failed to wrap data key: %w", err)
		}
		fullMetadata[MetaKeyVersion] = fmt.Sprintf("%d", envelope.KeyVersion)
		// generateDataKey always returns exactly keySize bytes;
		// the following check is a defensive assertion.
		if len(key) != keySize {
			zeroBytes(key)
			return nil, nil, fmt.Errorf("internal: generateDataKey returned unexpected key size %d (want %d)", len(key), keySize)
		}
	} else {
		key, err = e.deriveKey(salt)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to derive key: %w", err)
		}
		// deriveKey always returns exactly aesKeySize bytes via PBKDF2;
		// the following size check is a defensive assertion only.
		if len(key) != keySize {
			zeroBytes(key)
			return nil, nil, fmt.Errorf("internal: PBKDF2 returned unexpected key size %d (want %d)", len(key), keySize)
		}
	}
	defer zeroBytes(key)

	// Create cipher
	aeadCipher, err := createAEADCipher(algorithm, key)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	aead := aeadCipher.(cipher.AEAD)

	// Build the per-chunk streaming reader. This is the only encryption layer
	// for the fallback-v2 format; the outer AEAD Seal used by the legacy
	// fallback-v1 format is eliminated here. Each chunk is already authenticated
	// by the chunked AEAD, so a second full-object Seal is both redundant and
	// forces 2× peak memory allocation (chunkedBuf + Seal output).
	terminalBlock, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create terminal cipher: %w", err)
	}
	terminalAEAD, err := cipher.NewGCM(terminalBlock)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create terminal AEAD: %w", err)
	}
	chunkedReader, manifest, err := newChunkedEncryptReaderV2Bound(ctx, reader, aead, baseIV, e.chunkSize, e.bufferPool, terminalAEAD, object, bindingID)
	if err != nil {
		return nil, nil, err
	}

	// Encode manifest
	manifestEncoded, err := encodeManifest(manifest)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to encode manifest: %w", err)
	}

	// Update full metadata with chunked encryption info (stored in the object body)
	fullMetadata[MetaChunkedFormat] = "true"
	fullMetadata[MetaAlgorithm] = algorithm
	fullMetadata[MetaKeySalt] = encodeBase64(salt)
	fullMetadata[MetaIV] = encodeBase64(baseIV)
	fullMetadata[MetaChunkSize] = fmt.Sprintf("%d", e.chunkSize)
	fullMetadata[MetaManifest] = manifestEncoded
	fullMetadata[MetaIVDerivation] = "hkdf-sha256"
	fullMetadata[MetaKDFParams] = FormatKDFParams(e.defaultKDFParams())
	if originalETag != "" {
		fullMetadata[MetaOriginalETag] = originalETag
	}
	if originalSize > 0 {
		fullMetadata[MetaOriginalSize] = fmt.Sprintf("%d", originalSize)
	}
	if envelope != nil {
		fullMetadata[MetaKeyVersion] = fmt.Sprintf("%d", envelope.KeyVersion)
		if envelope.KeyID != "" {
			fullMetadata[MetaKMSKeyID] = envelope.KeyID
		}
		if envelope.Provider != "" {
			fullMetadata[MetaKMSProvider] = envelope.Provider
		}
		fullMetadata[MetaWrappedKeyCiphertext] = encodeBase64(envelope.Ciphertext)
	}
	// Keep structural chunk metadata in native headers so API preflight can
	// authenticate the terminal without decrypting the body metadata blob.
	structuralHeaders := map[string]string{
		MetaChunkedFormat:       fullMetadata[MetaChunkedFormat],
		MetaObjectFormatVersion: fullMetadata[MetaObjectFormatVersion],
		MetaObjectBindingID:     fullMetadata[MetaObjectBindingID],
		MetaChunkSize:           fullMetadata[MetaChunkSize],
		MetaManifest:            fullMetadata[MetaManifest],
	}
	if e.metadataKey != nil {
		if err := e.sealMetadataBlob(fullMetadata); err != nil {
			return nil, nil, err
		}
	}

	// Serialize full metadata to JSON (stored in the object body as a prefix)
	metadataJSON, err := encodeMetadataToJSON(fullMetadata)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to encode metadata: %w", err)
	}

	// Build the 4-byte big-endian metadata-length header.
	// This is the only allocation in the encrypt hot path; it is O(1) regardless
	// of object size, as opposed to the legacy path which allocated O(objectSize).
	headerBuf, err := checkedLengthPrefix(uint64(len(metadataJSON)))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to encode metadata length: %w", err)
	}

	// Stream: [4-byte header][metadata JSON][chunked ciphertext stream]
	// Peak memory ≈ len(headerBuf) + len(metadataJSON) — bounded by metadata, not by object size.
	streamingReader := io.MultiReader(
		bytes.NewReader(headerBuf[:]),
		bytes.NewReader(metadataJSON),
		chunkedReader,
	)

	// Create minimal header metadata (what goes into S3 object metadata headers)
	minimalMetadata := map[string]string{
		MetaEncrypted:       "true",
		MetaFallbackMode:    "true",
		MetaFallbackVersion: "2", // streaming chunked format; no outer AEAD wrapper
		MetaAlgorithm:       algorithm,
		MetaKeySalt:         encodeBase64(salt),
		MetaIV:              encodeBase64(baseIV),
	}
	if originalSize > 0 {
		minimalMetadata[MetaOriginalSize] = fmt.Sprintf("%d", originalSize)
	}
	if originalETag != "" {
		minimalMetadata[MetaOriginalETag] = originalETag
	}
	if envelope != nil {
		minimalMetadata[MetaKeyVersion] = fmt.Sprintf("%d", envelope.KeyVersion)
		if envelope.KeyID != "" {
			minimalMetadata[MetaKMSKeyID] = envelope.KeyID
		}
		if envelope.Provider != "" {
			minimalMetadata[MetaKMSProvider] = envelope.Provider
		}
		minimalMetadata[MetaWrappedKeyCiphertext] = encodeBase64(envelope.Ciphertext)
	}

	// Copy original user metadata (non-encryption keys).
	for k, v := range fullMetadata {
		if !isEncryptionPayloadMetadata(k) {
			minimalMetadata[k] = v
		}
	}

	// Preserve MetaContentType in minimal headers for AAD reconstruction.
	for _, spec := range ProtectedStandardKeys() {
		if value := fullMetadata[spec.Canonical]; value != "" {
			minimalMetadata[spec.Canonical] = value
		}
	}
	if blob := fullMetadata[MetaEncryptedMetadata]; blob != "" {
		minimalMetadata[MetaEncryptedMetadata] = blob
	}
	for key, value := range structuralHeaders {
		if value != "" {
			minimalMetadata[key] = value
		}
	}

	return streamingReader, minimalMetadata, nil
}

// decryptChunked implements streaming chunked decryption.
func (e *engine) decryptChunked(ctx context.Context, object ObjectContext, reader io.Reader, metadata map[string]string) (io.Reader, map[string]string, error) {
	// V1.0-CRYPTO-3: decrypt encrypted metadata blob if metadata key is configured.
	if e.metadataKey != nil {
		blobKey := MetaEncryptedMetadata
		if _, ok := metadata[MetaEncryptedMetadataCompact]; ok {
			blobKey = MetaEncryptedMetadataCompact
		}
		if blob, ok := metadata[blobKey]; ok && blob != "" {
			decryptedMeta, err := e.decryptMetadata(blob)
			if err != nil {
				return nil, nil, fmt.Errorf("decrypt metadata: %w", err)
			}
			for k, v := range decryptedMeta {
				metadata[k] = v
			}
			delete(metadata, blobKey)
		}
	}

	// Load manifest from metadata
	manifest, err := loadManifestFromMetadata(metadata)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load manifest: %w", err)
	}
	var bindingID []byte
	boundV2 := manifest.Version == int(ChunkedFormatV2) && metadata[MetaObjectFormatVersion] == "chunked-v2"
	if metadata[MetaObjectFormatVersion] == "chunked-v2" && !boundV2 {
		return nil, nil, fmt.Errorf("chunked-v2 format marker requires a v2 manifest")
	}
	if boundV2 {
		bindingID, err = parseObjectBindingID(metadata[MetaObjectBindingID])
		if err != nil {
			return nil, nil, err
		}
	}

	// Extract encryption parameters from metadata
	salt, err := decodeBase64(metadata[MetaKeySalt])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode salt: %w", err)
	}

	// Get algorithm from metadata (default to AES-GCM for backward compatibility)
	algorithm := metadata[MetaAlgorithm]
	if algorithm == "" {
		algorithm = AlgorithmAES256GCM
	}

	// Verify algorithm is supported
	if !isAlgorithmSupported(algorithm, e.supportedAlgorithms) {
		return nil, nil, fmt.Errorf("unsupported algorithm %s (not in supported list)", algorithm)
	}

	keySize := aesKeySize
	if algorithm == AlgorithmChaCha20Poly1305 {
		keySize = chacha20KeySize
	}

	var (
		key []byte
	)

	if e.kmsManager != nil && metadata[MetaWrappedKeyCiphertext] != "" {
		wrapped, err := decodeBase64(metadata[MetaWrappedKeyCiphertext])
		if err != nil {
			return nil, nil, fmt.Errorf("failed to decode wrapped data key: %w", err)
		}
		env := &KeyEnvelope{
			KeyID:      metadata[MetaKMSKeyID],
			KeyVersion: parseKeyVersion(metadata[MetaKeyVersion]),
			Provider:   metadata[MetaKMSProvider],
			Ciphertext: wrapped,
		}
		key, err = e.kmsManager.UnwrapKey(ctx, env, metadata)
		defer zeroBytes(key)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to unwrap data key: %w", err)
		}
		if len(key) != keySize {
			zeroBytes(key)
			return nil, nil, fmt.Errorf("failed to unwrap data key: KMS returned key of size %d, expected %d", len(key), keySize)
		}
	} else {
		// Read KDF params; absent -> legacy 100k PBKDF2.
		kdfParams, err := ParseKDFParams(metadata[MetaKDFParams])
		if err != nil {
			return nil, nil, fmt.Errorf("failed to parse KDF params: %w", err)
		}
		key, err = e.deriveKeyWithParams(salt, kdfParams)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to derive key: %w", err)
		}
		// deriveKey always returns exactly aesKeySize bytes via PBKDF2;
		// the following size check is a defensive assertion only.
		if len(key) != keySize {
			zeroBytes(key)
			return nil, nil, fmt.Errorf("internal: PBKDF2 returned unexpected key size %d (want %d)", len(key), keySize)
		}
	}
	if e.kmsManager == nil || metadata[MetaWrappedKeyCiphertext] == "" {
		defer zeroBytes(key)
	}

	// Create cipher using algorithm from metadata
	aeadCipher, err := createAEADCipher(algorithm, key)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create cipher for algorithm %s: %w", algorithm, err)
	}
	aead := aeadCipher.(cipher.AEAD)

	// Create chunked decrypt reader
	var terminalAEAD cipher.AEAD
	if manifest.Version == int(ChunkedFormatV2) {
		terminalBlock, terminalErr := aes.NewCipher(key)
		if terminalErr != nil {
			return nil, nil, fmt.Errorf("failed to create terminal cipher: %w", terminalErr)
		}
		terminalAEAD, terminalErr = cipher.NewGCM(terminalBlock)
		if terminalErr != nil {
			return nil, nil, fmt.Errorf("failed to create terminal AEAD: %w", terminalErr)
		}
	}
	var chunkedReader *chunkedDecryptReader
	if manifest.Version == int(ChunkedFormatV2) {
		if boundV2 {
			chunkedReader, err = newChunkedDecryptReaderV2Bound(ctx, reader, aead, manifest, e.bufferPool, terminalAEAD, object, bindingID)
		} else {
			chunkedReader, err = newLegacyChunkedDecryptReaderV2(ctx, reader, aead, manifest, e.bufferPool, terminalAEAD)
		}
	} else {
		chunkedReader, err = newChunkedDecryptReaderV1(ctx, reader, aead, manifest, e.bufferPool)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create chunked decrypt reader: %w", err)
	}

	// Use the registry-backed projector so fallback/chunked metadata restores
	// canonical, compact and legacy protected standard keys consistently.
	decMetadata := plaintextMetadataView(metadata, -1, metadata[MetaOriginalETag])
	if v := metadata["encryption-cache-control"]; v != "" {
		decMetadata["Cache-Control"] = v
	}
	if v := metadata["encryption-content-disposition"]; v != "" {
		decMetadata["Content-Disposition"] = v
	}

	// Restore the plaintext size. For chunked objects, derive it from the
	// ciphertext length when available because MetaChunkCount*MetaChunkSize is
	// only an upper bound when the final chunk is short. This also prevents a
	// stale original-size header from being exposed as the response length.
	if ciphertextSize, ok := metadata["Content-Length"]; ok {
		// Older chunked objects may not contain MetaOriginalSize or
		// MetaChunkCount. Content-Length still describes the stored ciphertext;
		// derive the exact plaintext length so callers do not accidentally
		// forward the ciphertext length alongside decrypted bytes.
		if ct, parseErr := strconv.ParseInt(ciphertextSize, 10, 64); parseErr == nil && ct > 0 {
			if plainSize, _, sizeErr := PlaintextSizeForCiphertext(metadata, ct); sizeErr == nil && plainSize > 0 {
				decMetadata["Content-Length"] = fmt.Sprintf("%d", plainSize)
			}
		}
	}
	if _, ok := decMetadata["Content-Length"]; !ok {
		if originalSize, ok := metadata[MetaOriginalSize]; ok {
			decMetadata["Content-Length"] = originalSize
		}
	}

	// Restore original ETag if available (only restore if we have it, otherwise don't include ETag)
	if originalETag, ok := metadata[MetaOriginalETag]; ok && originalETag != "" {
		decMetadata["ETag"] = originalETag
	}

	return chunkedReader, decMetadata, nil
}

// DecryptRange decrypts only the chunks needed for a specific plaintext range.
// This optimizes range requests by decrypting only necessary chunks.
// The source reader must contain the FULL encrypted object starting at chunk 0.
func (e *engine) DecryptRange(ctx context.Context, object ObjectContext, reader io.Reader, metadata map[string]string, plaintextStart, plaintextEnd int64) (io.Reader, map[string]string, error) {
	if err := object.Validate(); err != nil {
		return nil, nil, err
	}
	return e.decryptRange(ctx, object, reader, metadata, plaintextStart, plaintextEnd, false)
}

func (e *engine) AuthenticateChunkedTrailer(ctx context.Context, object ObjectContext, trailer io.Reader, metadata map[string]string, ciphertextSize int64) (ChunkedObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return ChunkedObjectInfo{}, err
	}
	if err := object.Validate(); err != nil {
		return ChunkedObjectInfo{}, err
	}
	expanded, err := e.expandMetadataForCrypto(metadata)
	if err != nil {
		return ChunkedObjectInfo{}, err
	}
	if blob := expanded[MetaEncryptedMetadata]; blob != "" {
		protected, decryptErr := e.decryptMetadata(blob)
		if decryptErr != nil {
			return ChunkedObjectInfo{}, fmt.Errorf("decrypt metadata: %w", decryptErr)
		}
		for key, value := range protected {
			expanded[key] = value
		}
	}
	version, err := ChunkedFormatVersion(expanded)
	if err != nil {
		return ChunkedObjectInfo{}, err
	}
	if version == ChunkedFormatV2 && expanded[MetaObjectFormatVersion] != "chunked-v2" {
		return ChunkedObjectInfo{}, fmt.Errorf("chunked-v2 trailer authentication requires declared chunked-v2 marker")
	}
	manifest, err := loadManifestFromMetadata(expanded)
	if err != nil {
		return ChunkedObjectInfo{}, err
	}
	var bindingID []byte
	if version == ChunkedFormatV2 {
		bindingID, err = parseObjectBindingID(expanded[MetaObjectBindingID])
		if err != nil {
			return ChunkedObjectInfo{}, err
		}
	}
	if version == ChunkedFormatV1 {
		plain, count, sizeErr := ChunkedPlaintextSize(ciphertextSize, manifest.ChunkSize, version)
		if sizeErr != nil {
			return ChunkedObjectInfo{}, sizeErr
		}
		return ChunkedObjectInfo{Version: version, ChunkCount: count, PlaintextSize: uint64(plain)}, nil // #nosec G115 -- ChunkedPlaintextSize rejects negative sizes
	}
	if ciphertextSize < ChunkedTerminalSize {
		return ChunkedObjectInfo{}, fmt.Errorf("%w: short ciphertext", ErrChunkedObjectIncomplete)
	}
	algorithm := expanded[MetaAlgorithm]
	if algorithm == "" {
		algorithm = AlgorithmAES256GCM
	}
	salt, err := decodeBase64(expanded[MetaKeySalt])
	if err != nil {
		return ChunkedObjectInfo{}, err
	}
	baseIV, err := decodeBase64(expanded[MetaIV])
	if err != nil {
		return ChunkedObjectInfo{}, err
	}
	var key []byte
	if e.kmsManager != nil && expanded[MetaWrappedKeyCiphertext] != "" {
		wrapped, decodeErr := decodeBase64(expanded[MetaWrappedKeyCiphertext])
		if decodeErr != nil {
			return ChunkedObjectInfo{}, decodeErr
		}
		key, err = e.kmsManager.UnwrapKey(ctx, &KeyEnvelope{KeyID: expanded[MetaKMSKeyID], KeyVersion: parseKeyVersion(expanded[MetaKeyVersion]), Provider: expanded[MetaKMSProvider], Ciphertext: wrapped}, expanded)
	} else {
		params, parseErr := ParseKDFParams(expanded[MetaKDFParams])
		if parseErr != nil {
			return ChunkedObjectInfo{}, parseErr
		}
		key, err = e.deriveKeyWithParams(salt, params)
	}
	// KeyManager implementations may return key material alongside an error.
	// Install cleanup before interpreting the result so failed unwraps cannot
	// extend the DEK lifetime.
	defer zeroBytes(key)
	if err != nil {
		return ChunkedObjectInfo{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return ChunkedObjectInfo{}, err
	}
	terminal, err := cipher.NewGCM(block)
	if err != nil {
		return ChunkedObjectInfo{}, err
	}
	tail := make([]byte, ChunkedTerminalSize)
	n, readErr := readChunkedTrailer(ctx, trailer, tail)
	if readErr != nil || n != ChunkedTerminalSize {
		return ChunkedObjectInfo{}, fmt.Errorf("%w: invalid trailer length", ErrChunkedObjectIncomplete)
	}
	var extra [1]byte
	n, extraErr := readChunkedTrailer(ctx, trailer, extra[:])
	if n != 0 || (extraErr != io.EOF && extraErr != io.ErrUnexpectedEOF) {
		return ChunkedObjectInfo{}, fmt.Errorf("%w: trailing bytes", ErrChunkedObjectIncomplete)
	}
	nonce, err := deriveTerminalNonceHKDF(baseIV, version)
	if err != nil {
		return ChunkedObjectInfo{}, err
	}
	var trailerAAD []byte
	if version == ChunkedFormatV2 {
		plainSize, count, sizeErr := ChunkedPlaintextSize(ciphertextSize, manifest.ChunkSize, version)
		if sizeErr != nil {
			return ChunkedObjectInfo{}, sizeErr
		}
		trailerAAD, err = buildObjectAAD(aadChunkedV2Trailer, object, bindingID, count, uint64(plainSize)) // #nosec G115 -- ChunkedPlaintextSize rejects negative sizes
	} else {
		trailerAAD = buildTerminalAAD(version)
	}
	if err != nil {
		return ChunkedObjectInfo{}, err
	}
	plain, err := terminal.Open(nil, nonce, tail[:ChunkedTerminalSize], trailerAAD)
	if err != nil {
		return ChunkedObjectInfo{}, fmt.Errorf("%w: %v", ErrChunkedObjectIncomplete, err)
	}
	count, size, err := decodeChunkedTerminal(plain)
	if err != nil {
		return ChunkedObjectInfo{}, err
	}
	if size > uint64(math.MaxInt64) {
		return ChunkedObjectInfo{}, fmt.Errorf("%w: plaintext size overflow", ErrChunkedObjectIncomplete)
	}
	plaintextSize := int64(size)
	canonical, err := ChunkedCiphertextSize(plaintextSize, manifest.ChunkSize, version)
	if err != nil || canonical != ciphertextSize {
		return ChunkedObjectInfo{}, fmt.Errorf("%w: size mismatch", ErrChunkedObjectIncomplete)
	}
	canonicalCount, err := ChunkedDataChunkCount(plaintextSize, manifest.ChunkSize)
	if err != nil || count != canonicalCount {
		return ChunkedObjectInfo{}, fmt.Errorf("%w: count mismatch", ErrChunkedObjectIncomplete)
	}
	return ChunkedObjectInfo{Version: version, ChunkCount: count, PlaintextSize: size, Authenticated: true}, nil
}

func readChunkedTrailer(ctx context.Context, reader io.Reader, dst []byte) (int, error) {
	read := 0
	for read < len(dst) {
		select {
		case <-ctx.Done():
			return read, ctx.Err()
		default:
		}
		n, err := reader.Read(dst[read:])
		read += n
		if err != nil {
			if read == len(dst) {
				return read, nil
			}
			return read, err
		}
		if n == 0 {
			return read, io.ErrNoProgress
		}
	}
	return read, nil
}

// DecryptRangeOptimized is like DecryptRange but assumes the source reader
// already begins at the first encrypted chunk required by the range (i.e.
// the caller has already translated the plaintext range to a ciphertext
// range and fetched only those bytes from the backend). The reader will
// NOT skip leading chunks.
func (e *engine) DecryptRangeOptimized(ctx context.Context, object ObjectContext, reader io.Reader, metadata map[string]string, plaintextStart, plaintextEnd int64) (io.Reader, map[string]string, error) {
	if err := object.Validate(); err != nil {
		return nil, nil, err
	}
	return e.decryptRange(ctx, object, reader, metadata, plaintextStart, plaintextEnd, true)
}

// decryptRange is the shared implementation for DecryptRange and DecryptRangeOptimized.
func (e *engine) decryptRange(ctx context.Context, object ObjectContext, reader io.Reader, metadata map[string]string, plaintextStart, plaintextEnd int64, isOptimizedSource bool) (io.Reader, map[string]string, error) {
	if !e.IsEncrypted(metadata) {
		return nil, nil, fmt.Errorf("object is not encrypted")
	}

	// Expand compacted metadata first
	expandedMetadata, err := e.expandMetadataForCrypto(metadata)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to expand metadata: %w", err)
	}

	// Validate a clear manifest before decrypting protected metadata. If the
	// manifest is not available outside the protected blob, fail closed rather
	// than using attacker-controlled metadata to reach decryption or I/O.
	manifestForRange, manifestErr := loadManifestFromMetadata(expandedMetadata)
	if manifestErr != nil {
		return nil, nil, fmt.Errorf("failed to load manifest: %w", manifestErr)
	}
	if err := validateChunkSize(manifestForRange.ChunkSize); err != nil {
		return nil, nil, fmt.Errorf("invalid chunked manifest")
	}

	// V1.0-CRYPTO-3: decrypt encrypted metadata blob if metadata key is configured.
	if e.metadataKey != nil {
		blobKey := MetaEncryptedMetadata
		if _, ok := expandedMetadata[MetaEncryptedMetadataCompact]; ok {
			blobKey = MetaEncryptedMetadataCompact
		}
		if blob, ok := expandedMetadata[blobKey]; ok && blob != "" {
			decryptedMeta, err := e.decryptMetadata(blob)
			if err != nil {
				return nil, nil, fmt.Errorf("decrypt metadata: %w", err)
			}
			for k, v := range decryptedMeta {
				expandedMetadata[k] = v
			}
			delete(expandedMetadata, blobKey)
		}
	}

	// Only supports chunked format for range optimization
	if expandedMetadata[MetaObjectFormatVersion] == "buffered-v2" {
		return nil, nil, fmt.Errorf("buffered-v2 format marker cannot use range chunked metadata")
	}
	if !isChunkedFormat(expandedMetadata) {
		return nil, nil, fmt.Errorf("range optimization only supported for chunked format")
	}

	// Load the post-decryption manifest so protected metadata remains the
	// source of the actual encryption parameters after the clear preflight.
	manifestForRange, manifestErr = loadManifestFromMetadata(expandedMetadata)
	if manifestErr != nil {
		return nil, nil, fmt.Errorf("failed to load manifest: %w", manifestErr)
	}
	if err := validateChunkSize(manifestForRange.ChunkSize); err != nil {
		return nil, nil, fmt.Errorf("invalid chunked manifest")
	}
	if expandedMetadata[MetaObjectFormatVersion] == "chunked-v2" {
		if manifestForRange.Version != int(ChunkedFormatV2) {
			return nil, nil, fmt.Errorf("chunked-v2 format marker requires a v2 manifest")
		}
		if _, bindingErr := parseObjectBindingID(expandedMetadata[MetaObjectBindingID]); bindingErr != nil {
			return nil, nil, bindingErr
		}
	}
	// Get plaintext size for validation. Prefer the caller's original size when
	// the stored content length is absent or is a legacy/non-canonical fixture.
	plaintextSize, err := GetPlaintextSizeFromMetadata(expandedMetadata)
	// For optimized v2 reads, the full-object Content-Length-derived size is
	// authoritative. MetaOriginalSize may be stale and must not widen a range.
	if !isOptimizedSource {
		if original, parseErr := strconv.ParseInt(expandedMetadata[MetaOriginalSize], 10, 64); parseErr == nil && original >= 0 {
			plaintextSize, err = original, nil
		}
	}
	if err != nil && expandedMetadata[MetaOriginalSize] != "" {
		plaintextSize, err = strconv.ParseInt(expandedMetadata[MetaOriginalSize], 10, 64)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get plaintext size: %w", err)
	}
	// Validate range (similar to HTTP range validation)
	if plaintextStart < 0 || plaintextStart >= plaintextSize || plaintextEnd < plaintextStart || plaintextEnd >= plaintextSize {
		return nil, nil, fmt.Errorf("range not satisfiable: %d-%d (size: %d)", plaintextStart, plaintextEnd, plaintextSize)
	}

	// Load manifest
	manifest, err := loadManifestFromMetadata(expandedMetadata)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load manifest: %w", err)
	}

	// Compute ChunkCount if missing from the manifest. The encrypt path does
	// not populate manifest.ChunkCount (see chunked.go: it's incremented at
	// read-time, and metadata is snapshotted before any reads). For the
	// regular GET path this is benign because Decrypt streams the whole
	// object; for DecryptRange we need the count up-front. Derive it from
	// the original plaintext size and chunk size (both always in metadata).
	if manifest.ChunkCount == 0 && manifest.ChunkSize > 0 && plaintextSize > 0 {
		chunkCount, countErr := ChunkedDataChunkCount(plaintextSize, manifest.ChunkSize)
		if countErr != nil {
			return nil, nil, fmt.Errorf("invalid chunk count: %w", countErr)
		}
		manifest.ChunkCount = chunkCount
	}

	// Extract encryption parameters
	salt, err := decodeBase64(expandedMetadata[MetaKeySalt])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode salt: %w", err)
	}

	baseIV, err := decodeBase64(expandedMetadata[MetaIV])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode base IV: %w", err)
	}

	// Get algorithm from metadata
	algorithm := expandedMetadata[MetaAlgorithm]
	if algorithm == "" {
		algorithm = AlgorithmAES256GCM
	}

	// Verify algorithm is supported
	if !isAlgorithmSupported(algorithm, e.supportedAlgorithms) {
		return nil, nil, fmt.Errorf("unsupported algorithm %s", algorithm)
	}

	keySize := aesKeySize
	if algorithm == AlgorithmChaCha20Poly1305 {
		keySize = chacha20KeySize
	}

	var (
		key []byte
	)

	if e.kmsManager != nil && expandedMetadata[MetaWrappedKeyCiphertext] != "" {
		wrapped, err := decodeBase64(expandedMetadata[MetaWrappedKeyCiphertext])
		if err != nil {
			return nil, nil, fmt.Errorf("failed to decode wrapped data key: %w", err)
		}
		env := &KeyEnvelope{
			KeyID:      expandedMetadata[MetaKMSKeyID],
			KeyVersion: parseKeyVersion(expandedMetadata[MetaKeyVersion]),
			Provider:   expandedMetadata[MetaKMSProvider],
			Ciphertext: wrapped,
		}
		key, err = e.kmsManager.UnwrapKey(ctx, env, expandedMetadata)
		defer zeroBytes(key)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to unwrap data key: %w", err)
		}
		if len(key) != keySize {
			zeroBytes(key)
			return nil, nil, fmt.Errorf("failed to unwrap data key: KMS returned key of size %d, expected %d", len(key), keySize)
		}
	} else {
		// Read KDF params; absent -> legacy 100k PBKDF2.
		kdfParams, err := ParseKDFParams(expandedMetadata[MetaKDFParams])
		if err != nil {
			return nil, nil, fmt.Errorf("failed to parse KDF params: %w", err)
		}
		key, err = e.deriveKeyWithParams(salt, kdfParams)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to derive key: %w", err)
		}
		// deriveKey always returns exactly aesKeySize bytes via PBKDF2;
		// the following size check is a defensive assertion only.
		if len(key) != keySize {
			zeroBytes(key)
			return nil, nil, fmt.Errorf("internal: PBKDF2 returned unexpected key size %d (want %d)", len(key), keySize)
		}
	}
	if e.kmsManager == nil || expandedMetadata[MetaWrappedKeyCiphertext] == "" {
		defer zeroBytes(key)
	}

	// Create cipher
	aeadCipher, err := createAEADCipher(algorithm, key)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	aead := aeadCipher.(cipher.AEAD)

	// Create range-aware decrypt reader
	var rangeReader *rangeDecryptReader
	if manifest.Version == int(ChunkedFormatV2) && expandedMetadata[MetaObjectFormatVersion] == "chunked-v2" {
		if expandedMetadata[MetaObjectFormatVersion] != "chunked-v2" {
			return nil, nil, fmt.Errorf("unsupported or missing chunked-v2 format marker")
		}
		bindingID, bindingErr := parseObjectBindingID(expandedMetadata[MetaObjectBindingID])
		if bindingErr != nil {
			return nil, nil, bindingErr
		}
		var rangeErr error
		rangeReader, rangeErr = newRangeDecryptReaderBound(reader, aead, manifest, baseIV, plaintextStart, plaintextEnd, e.bufferPool, isOptimizedSource, plaintextSize, object, bindingID)
		if rangeErr != nil {
			return nil, nil, fmt.Errorf("failed to create range reader: %w", rangeErr)
		}
	} else {
		rangeReader, err = newRangeDecryptReader(reader, aead, manifest, baseIV, plaintextStart, plaintextEnd, e.bufferPool, isOptimizedSource, plaintextSize)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to create range reader: %w", err)
		}
	}

	// Restore protected standard headers through the shared registry view.
	decMetadata := plaintextMetadataView(expandedMetadata, -1, expandedMetadata[MetaOriginalETag])

	// Set Content-Length to the range size
	rangeSize := plaintextEnd - plaintextStart + 1
	decMetadata["Content-Length"] = fmt.Sprintf("%d", rangeSize)

	return rangeReader, decMetadata, nil
}

// needsMetadataFallback checks if metadata would overflow provider limits
func (e *engine) needsMetadataFallback(metadata map[string]string) bool {
	// Try compacting first
	compacted, err := e.compactor.CompactMetadata(metadata)
	if err != nil {
		// If compaction fails, we definitely need fallback
		return true
	}

	// Check if compacted metadata fits
	return e.providerProfile.ValidateMetadataSize(persistedMetadataEnvelope(compacted)) != nil
}

// encryptWithMetadataFallback encrypts data with metadata stored in object body
func (e *engine) encryptWithMetadataFallback(ctx context.Context, object ObjectContext, plaintext []byte, fullMetadata map[string]string, contentType string, originalSize int64, originalETag string, salt, nonce, key []byte, envelope *KeyEnvelope, bindingID []byte) (io.Reader, map[string]string, error) {
	data := plaintext
	algorithm := e.preferredAlgorithm
	if len(bindingID) != 16 {
		return nil, nil, fmt.Errorf("fallback-v2: invalid binding ID")
	}
	keySize := aesKeySize
	if algorithm == AlgorithmChaCha20Poly1305 {
		keySize = chacha20KeySize
	}
	if len(key) != keySize {
		return nil, nil, fmt.Errorf("fallback-v2: invalid data key size %d (want %d)", len(key), keySize)
	}

	// Create cipher
	aeadCipher, err := createAEADCipher(algorithm, key)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create cipher for algorithm %s: %w", algorithm, err)
	}

	// Serialize full metadata to JSON
	metadataJSON, err := encodeMetadataToJSON(fullMetadata)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to encode metadata: %w", err)
	}

	// Build a single plaintext buffer for the AEAD Seal call to avoid holding
	// intermediate copies (finalData + dataToEncryptFinal) on top of the
	// caller's plaintext slice.
	metadataHeader, err := checkedLengthPrefix(uint64(len(metadataJSON)))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to encode metadata length: %w", err)
	}
	if len(metadataJSON) > math.MaxInt-4 || len(data) > math.MaxInt-4-len(metadataJSON) {
		return nil, nil, fmt.Errorf("fallback-v2: plaintext size exceeds int")
	}
	ptSize := 4 + len(metadataJSON) + len(data)
	pt := make([]byte, ptSize)
	copy(pt[:4], metadataHeader[:])
	copy(pt[4:], metadataJSON)
	copy(pt[4+len(metadataJSON):], data)

	// New fallback writes use the same trusted identity contract as buffered-v2.
	// Legacy fallback-v1 remains read-only in decryptFallbackV1.
	aad, err := buildObjectAAD(aadBufferedV2, object, bindingID)
	if err != nil {
		return nil, nil, err
	}

	// Encrypt the combined data
	ciphertext := aeadCipher.Seal(nil, nonce, pt, aad)

	// Zeroize the intermediate plaintext buffer to minimise key material lifetime.
	zeroBytes(pt)

	// Create minimal header metadata
	minimalMetadata := map[string]string{
		MetaEncrypted:           "true",
		MetaFallbackMode:        "true",
		MetaFallbackVersion:     "3",
		MetaObjectFormatVersion: "buffered-fallback-v2",
		MetaObjectBindingID:     base64.RawURLEncoding.EncodeToString(bindingID),
		MetaAlgorithm:           algorithm,
		MetaKeySalt:             encodeBase64(salt),
		MetaIV:                  encodeBase64(nonce),
		MetaOriginalSize:        fmt.Sprintf("%d", originalSize),
		MetaOriginalETag:        originalETag,
		MetaKDFParams:           FormatKDFParams(e.defaultKDFParams()),
	}
	if envelope != nil {
		minimalMetadata[MetaKeyVersion] = fmt.Sprintf("%d", envelope.KeyVersion)
		minimalMetadata[MetaWrappedKeyCiphertext] = encodeBase64(envelope.Ciphertext)
		if envelope.KeyID != "" {
			minimalMetadata[MetaKMSKeyID] = envelope.KeyID
		}
		if envelope.Provider != "" {
			minimalMetadata[MetaKMSProvider] = envelope.Provider
		}
	}

	// Preserve MetaContentType in minimal headers so the decrypt path can
	// reconstruct AAD without falling back to the S3 Content-Type header.
	for _, spec := range ProtectedStandardKeys() {
		if value := fullMetadata[spec.Canonical]; value != "" {
			minimalMetadata[spec.Canonical] = value
		}
	}
	if blob := fullMetadata[MetaEncryptedMetadata]; blob != "" {
		minimalMetadata[MetaEncryptedMetadata] = blob
	}

	compactedMetadata, err := e.compactor.CompactMetadata(minimalMetadata)
	if err != nil {
		return nil, nil, fmt.Errorf("fallback-v2: failed to compact headers: %w", err)
	}
	if err := e.providerProfile.ValidateMetadataSize(persistedMetadataEnvelope(compactedMetadata)); err != nil {
		return nil, nil, err
	}
	return bytes.NewReader(ciphertext), compactedMetadata, nil
}

// isFallbackMode checks if the metadata indicates fallback mode
func (e *engine) isFallbackMode(metadata map[string]string) bool {
	fallback, ok := metadata[MetaFallbackMode]
	return ok && fallback == "true"
}

// decryptWithMetadataFallback decrypts data with metadata stored in object body
func (e *engine) decryptWithMetadataFallback(ctx context.Context, object ObjectContext, reader io.Reader, metadata map[string]string) (io.Reader, map[string]string, error) {
	// V1.0-SEC-27: dispatch on the on-disk format version stored in header metadata.
	//
	// Version "2" (MetaFallbackVersion == "2"): streaming format written by the
	// fixed encryptChunkedWithMetadataFallback. The object body is:
	//   [4-byte BE metadata_length][metadata_json][chunked_ciphertext_stream]
	// There is no outer AEAD wrapper; per-chunk AEAD integrity is provided by
	// the chunked layer. Decryption delegates to decryptChunked after parsing
	// the in-body metadata prefix, which is fully streaming — no io.ReadAll.
	//
	// Legacy / absent version: the object was encrypted by the old code which
	// wrapped the chunked ciphertext in a second outer AEAD Seal. Handled by
	// decryptFallbackV1 for backward compatibility.
	if metadata[MetaFallbackVersion] == "3" {
		if metadata[MetaObjectFormatVersion] != "buffered-fallback-v2" {
			return nil, nil, fmt.Errorf("fallback-v2: unsupported or missing bound format marker")
		}
		return e.decryptFallbackBound(ctx, object, reader, metadata)
	}
	if metadata[MetaFallbackVersion] == "2" {
		return e.decryptFallbackV2(ctx, object, reader, metadata)
	}
	if metadata[MetaFallbackVersion] != "" && metadata[MetaFallbackVersion] != "1" {
		return nil, nil, fmt.Errorf("fallback: unsupported format version %q", metadata[MetaFallbackVersion])
	}
	return e.decryptFallbackV1(reader, metadata)
}

// decryptFallbackBound opens the current buffered overflow format. Its
// declared marker is terminal: authentication errors never enter v1 recovery.
func (e *engine) decryptFallbackBound(ctx context.Context, object ObjectContext, reader io.Reader, metadata map[string]string) (io.Reader, map[string]string, error) {
	bindingID, err := parseObjectBindingID(metadata[MetaObjectBindingID])
	if err != nil {
		return nil, nil, err
	}
	salt, err := decodeBase64(metadata[MetaKeySalt])
	if err != nil {
		return nil, nil, fmt.Errorf("fallback-v2: failed to decode salt: %w", err)
	}
	iv, err := decodeBase64(metadata[MetaIV])
	if err != nil {
		return nil, nil, fmt.Errorf("fallback-v2: failed to decode IV: %w", err)
	}
	var key []byte
	if e.kmsManager != nil {
		if metadata[MetaWrappedKeyCiphertext] == "" || metadata[MetaKMSKeyID] == "" || metadata[MetaKMSProvider] == "" || parseKeyVersion(metadata[MetaKeyVersion]) <= 0 {
			return nil, nil, fmt.Errorf("fallback-v2: incomplete wrapped key metadata")
		}
		wrapped, decodeErr := decodeBase64(metadata[MetaWrappedKeyCiphertext])
		if decodeErr != nil {
			return nil, nil, fmt.Errorf("fallback-v2: failed to decode wrapped data key: %w", decodeErr)
		}
		env := &KeyEnvelope{
			KeyID:      metadata[MetaKMSKeyID],
			KeyVersion: parseKeyVersion(metadata[MetaKeyVersion]),
			Provider:   metadata[MetaKMSProvider],
			Ciphertext: wrapped,
		}
		if env.KeyID == "" || len(env.Ciphertext) == 0 {
			return nil, nil, fmt.Errorf("fallback-v2: incomplete wrapped key metadata")
		}
		key, err = e.kmsManager.UnwrapKey(ctx, env, metadata)
		if err != nil {
			return nil, nil, fmt.Errorf("fallback-v2: failed to unwrap data key: %w", err)
		}
	} else {
		params, parseErr := ParseKDFParams(metadata[MetaKDFParams])
		if parseErr != nil {
			return nil, nil, fmt.Errorf("fallback-v2: failed to parse KDF params: %w", parseErr)
		}
		key, err = e.deriveKeyWithParams(salt, params)
		if err != nil {
			return nil, nil, err
		}
	}
	defer zeroBytes(key)
	keySize := aesKeySize
	if metadata[MetaAlgorithm] == AlgorithmChaCha20Poly1305 {
		keySize = chacha20KeySize
	}
	if len(key) != keySize {
		return nil, nil, fmt.Errorf("fallback-v2: invalid data key size %d (want %d)", len(key), keySize)
	}
	aead, err := createAEADCipher(metadata[MetaAlgorithm], key)
	if err != nil {
		return nil, nil, err
	}
	ciphertext, err := io.ReadAll(reader)
	if err != nil {
		return nil, nil, err
	}
	aad, err := buildObjectAAD(aadBufferedV2, object, bindingID)
	if err != nil {
		return nil, nil, err
	}
	plaintext, err := aead.Open(nil, iv, ciphertext, aad)
	if err != nil {
		return nil, nil, fmt.Errorf("fallback-v2: authentication failed: %w", err)
	}
	if len(plaintext) < 4 {
		return nil, nil, fmt.Errorf("fallback-v2: encrypted data too short")
	}
	metadataEnd, err := checkedMetadataEnd(binary.BigEndian.Uint32(plaintext[:4]), uint64(len(plaintext)))
	if err != nil {
		return nil, nil, fmt.Errorf("fallback-v2: invalid metadata length")
	}
	fullMetadata, err := decodeMetadataFromJSON(plaintext[4:metadataEnd])
	if err != nil {
		return nil, nil, fmt.Errorf("fallback-v2: failed to decode metadata: %w", err)
	}
	decMetadata := plaintextMetadataView(fullMetadata, -1, fullMetadata[MetaOriginalETag])
	if v := fullMetadata[MetaOriginalSize]; v != "" {
		decMetadata["Content-Length"] = v
	}
	if v := fullMetadata[MetaOriginalETag]; v != "" {
		decMetadata["ETag"] = v
	}
	return bytes.NewReader(plaintext[metadataEnd:]), decMetadata, nil
}

// decryptFallbackV2 decrypts objects written by the fixed (V1.0-SEC-27) fallback
// encrypt path. Format: [4-byte BE metadata_length][metadata_json][chunked_stream].
// No outer AEAD — integrity comes from the per-chunk AEAD in the chunked layer.
func (e *engine) decryptFallbackV2(ctx context.Context, object ObjectContext, reader io.Reader, headerMetadata map[string]string) (io.Reader, map[string]string, error) {
	_, present := metadataValue(headerMetadata, MetaEncryptedMetadata)
	if !present {
		_, present = metadataValue(headerMetadata, MetaEncryptedMetadataCompact)
	}
	return e.decryptFallbackV2WithProvenance(ctx, object, reader, headerMetadata, present)
}

func (e *engine) decryptFallbackV2WithProvenance(ctx context.Context, object ObjectContext, reader io.Reader, headerMetadata map[string]string, headerBlobPresent bool) (io.Reader, map[string]string, error) {
	prefix, err := ReadFallbackV2Prefix(ctx, reader)
	if err != nil {
		return nil, nil, err
	}
	fullMetadata := MergeFallbackV2Metadata(headerMetadata, prefix)
	if !headerBlobPresent {
		fullMetadata = mergeLegacyFallbackControls(headerMetadata, prefix)
	}

	// The remainder of reader is the raw chunked ciphertext stream. Delegate
	// to decryptChunked which is fully streaming — no io.ReadAll required.
	return e.decryptChunked(ctx, object, reader, fullMetadata)
}

// decryptFallbackV1 decrypts objects written by the legacy fallback encrypt path
// (before V1.0-SEC-27). The object body is the output of aead.Seal applied over
// [4-byte metadata_length][metadata_json][chunked_ciphertext]. This path is kept
// for backward compatibility with objects already stored in S3.
//
// Deprecated: new objects are written using the streaming v2 format.
// This path may be removed no earlier than v3.0.
func (e *engine) decryptFallbackV1(reader io.Reader, metadata map[string]string) (io.Reader, map[string]string, error) {
	// Extract encryption parameters from header metadata
	salt, err := decodeBase64(metadata[MetaKeySalt])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode salt: %w", err)
	}

	iv, err := decodeBase64(metadata[MetaIV])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode IV: %w", err)
	}

	algorithm := metadata[MetaAlgorithm]
	if algorithm == "" {
		algorithm = AlgorithmAES256GCM
	}

	// Verify algorithm is supported
	if !isAlgorithmSupported(algorithm, e.supportedAlgorithms) {
		return nil, nil, fmt.Errorf("unsupported algorithm %s (not in supported list)", algorithm)
	}

	// Read KDF params; absent -> legacy 100k PBKDF2.
	kdfParams, err := ParseKDFParams(metadata[MetaKDFParams])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse KDF params: %w", err)
	}
	// Derive key
	key, err := e.deriveKeyWithParams(salt, kdfParams)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to derive key: %w", err)
	}
	defer zeroBytes(key)

	// Adjust key size for algorithm
	keySize := aesKeySize
	if algorithm == AlgorithmChaCha20Poly1305 {
		keySize = chacha20KeySize
	}
	// deriveKey always returns exactly aesKeySize bytes via PBKDF2;
	// the following size check is a defensive assertion only.
	if len(key) != keySize {
		zeroBytes(key)
		return nil, nil, fmt.Errorf("internal: PBKDF2 returned unexpected key size %d (want %d)", len(key), keySize)
	}

	// Create cipher
	aeadCipher, err := createAEADCipher(algorithm, key)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	// Read all encrypted data (legacy path requires full materialization due to outer AEAD Seal)
	ciphertext, err := io.ReadAll(reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read encrypted data: %w", err)
	}

	// Build AAD from available metadata.
	//
	// For legacy fallback-v1 objects the full metadata (including MetaContentType)
	// is stored inside the encrypted body, so it is not available until after
	// decryption.  The only Content-Type value we have in the header metadata is
	// the "Content-Type" key that was copied to the minimal headers (it is not
	// classified as encryption metadata).  We therefore fall back to it when
	// MetaContentType is absent.  This is safe for objects created through the
	// gateway because the gateway always stores a deterministic Content-Type with
	// S3, so the value returned in a GetObject response matches the value that
	// was fed into the AAD at encryption time.  New fallback objects set
	// MetaContentType explicitly in the minimal headers, so the fallback is only
	// required for objects created before that change.
	contentType := metadata[MetaContentType]
	if contentType == "" {
		contentType = metadata["Content-Type"]
	}
	originalSize := metadata[MetaOriginalSize]
	aadMeta := map[string]string{
		"Content-Type":   contentType,
		MetaOriginalSize: originalSize,
	}
	aad, err := buildAAD(algorithm, salt, iv, aadMeta)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to build AAD: %w", err)
	}

	// Decrypt the data (try new format first, then legacy)
	plaintext, err := aeadCipher.Open(nil, iv, ciphertext, aad)
	if err != nil {
		aadLegacy := buildAADLegacy(algorithm, salt, iv, aadMeta)
		plaintext, err = aeadCipher.Open(nil, iv, ciphertext, aadLegacy)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to decrypt data: %w", err)
		}
	}

	// Parse the decrypted data: [metadata_length][metadata_json][actual_data]
	if len(plaintext) < 4 {
		return nil, nil, fmt.Errorf("encrypted data too short for fallback format")
	}

	metadataEnd, err := checkedMetadataEnd(binary.BigEndian.Uint32(plaintext[:4]), uint64(len(plaintext)))
	if err != nil {
		return nil, nil, fmt.Errorf("invalid metadata length in fallback format")
	}

	metadataStart := 4
	metadataJSON := plaintext[metadataStart:metadataEnd]
	actualData := plaintext[metadataEnd:]

	// Parse metadata from JSON
	fullMetadata, err := decodeMetadataFromJSON(metadataJSON)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode metadata from fallback: %w", err)
	}
	for _, spec := range ProtectedStandardKeys() {
		if fullMetadata[spec.Canonical] != "" {
			continue
		}
		if value := fullMetadata[spec.Header]; value != "" {
			fullMetadata[spec.Canonical] = value
			continue
		}
		for _, legacy := range spec.Legacy {
			if value := fullMetadata[legacy]; value != "" {
				fullMetadata[spec.Canonical] = value
				break
			}
		}
	}

	var finalReader io.Reader = bytes.NewReader(actualData)

	decMetadata := plaintextMetadataView(fullMetadata, -1, fullMetadata[MetaOriginalETag])
	if originalSize := fullMetadata[MetaOriginalSize]; originalSize != "" {
		decMetadata["Content-Length"] = originalSize
	}

	return finalReader, decMetadata, nil
}

// IsEncrypted checks if the metadata indicates the object is encrypted.
func (e *engine) IsEncrypted(metadata map[string]string) bool {
	return IsEncryptedMetadata(metadata)
}

// IsEncryptedMetadata returns true when the given metadata map contains a
// recognised encryption marker whose value is "true". Extracted as a
// package-level function so that PassthroughEngine and other implementations
// can reuse the same check without duplicating the key-name logic.
func IsEncryptedMetadata(meta map[string]string) bool {
	if meta == nil {
		return false
	}

	for key, encrypted := range meta {
		if encrypted != "true" {
			continue
		}
		if spec, ok := LookupMetaKey(key); ok && strings.EqualFold(spec.Canonical, MetaEncrypted) {
			return true
		}
	}

	return false
}

// computeETag is implemented in etag_default.go (non-FIPS) and etag_fips.go (FIPS build).
// S3 treats ETags as opaque identifiers; both MD5 and SHA-256 are functionally equivalent
// for this gateway's purposes.

// buildAADLegacy is the old pipe-delimited AAD format.
// Kept for backward compatibility when decrypting objects created
// before the AAD canonicalization fix (V1.0-SEC-H01).
func buildAADLegacy(algorithm string, salt, nonce []byte, meta map[string]string) []byte {
	var b bytes.Buffer
	b.WriteString("alg:")
	b.WriteString(algorithm)
	b.WriteString("|salt:")
	b.WriteString(encodeBase64(salt))
	b.WriteString("|iv:")
	b.WriteString(encodeBase64(nonce))
	if kv := meta[MetaKeyVersion]; kv != "" {
		b.WriteString("|kv:")
		b.WriteString(kv)
	}
	if ct := meta["Content-Type"]; ct != "" {
		b.WriteString("|ct:")
		b.WriteString(ct)
	}
	if osz := meta[MetaOriginalSize]; osz != "" {
		b.WriteString("|osz:")
		b.WriteString(osz)
	}
	return b.Bytes()
}

// buildAAD constructs additional authenticated data from stable metadata fields.
// Uses length-prefixed encoding to prevent injection attacks (V1.0-SEC-H01).
// Fields are written in a fixed canonical order.
func buildAAD(algorithm string, salt, nonce []byte, meta map[string]string) ([]byte, error) {
	var b bytes.Buffer
	// Fixed order for canonicalization
	for _, field := range [][]byte{
		[]byte(algorithm), salt, nonce,
		[]byte(meta[MetaKeyVersion]),
		[]byte(meta["Content-Type"]),
		[]byte(meta[MetaOriginalSize]),
	} {
		if err := writeLengthPrefixed(&b, field); err != nil {
			return nil, err
		}
	}
	return b.Bytes(), nil
}

// checkedLengthPrefix validates the wire length before narrowing it to uint32.
// Taking a length rather than a slice also permits allocation-free boundary tests.
func checkedLengthPrefix(length uint64) ([4]byte, error) {
	var prefix [4]byte
	if length > math.MaxUint32 {
		return prefix, fmt.Errorf("length %d exceeds uint32", length)
	}
	binary.BigEndian.PutUint32(prefix[:], uint32(length))
	return prefix, nil
}

// checkedMetadataEnd validates a metadata prefix without narrowing the available
// plaintext length or converting the declared length to a platform-sized int.
// The returned slice index is bounded by plaintextLength on both 32- and 64-bit hosts.
func checkedMetadataEnd(metadataLength uint32, plaintextLength uint64) (uint64, error) {
	if plaintextLength < 4 || uint64(metadataLength) > plaintextLength-4 {
		return 0, fmt.Errorf("invalid metadata length in fallback format")
	}
	return 4 + uint64(metadataLength), nil
}

// writeLengthPrefixed writes data to buf prefixed with its length as a big-endian uint32.
func writeLengthPrefixed(buf *bytes.Buffer, data []byte) error {
	prefix, err := checkedLengthPrefix(uint64(len(data)))
	if err != nil {
		return err
	}
	buf.Write(prefix[:])
	buf.Write(data)
	return nil
}

// zeroBytes overwrites a byte slice with zeros for secure memory cleanup.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func parseKeyVersion(value string) int {
	if value == "" {
		return 0
	}
	if v, err := strconv.Atoi(value); err == nil {
		return v
	}
	return 0
}

// encodeMetadataToJSON encodes metadata map to JSON bytes
func encodeMetadataToJSON(metadata map[string]string) ([]byte, error) {
	return json.Marshal(metadata)
}

// decodeMetadataFromJSON decodes JSON bytes to metadata map
func decodeMetadataFromJSON(data []byte) (map[string]string, error) {
	var metadata map[string]string
	err := json.Unmarshal(data, &metadata)
	return metadata, err
}

// Close zeroizes sensitive key material held by the engine (the master password
// bytes) so they do not linger on the heap after the engine is no longer needed.
// It is safe to call Close multiple times; subsequent calls are no-ops.
//
// Usage: obtain the engine as io.Closer via type assertion:
//
//	if c, ok := eng.(io.Closer); ok { defer c.Close() }
func (e *engine) Close() error {
	zeroBytes(e.password)
	return nil
}
