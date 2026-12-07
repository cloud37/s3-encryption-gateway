package api

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"strconv"
	"strings"
)

// uploadETagReader hashes bytes as encryption consumes them; it does not
// buffer plaintext or trust an unverified request-supplied checksum.
type uploadETagReader struct {
	r   io.Reader
	h   hash.Hash
	n   int64
	eof bool
}

func (r *uploadETagReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		_, _ = r.h.Write(p[:n])
		r.n += int64(n)
	}
	if err == io.EOF {
		r.eof = true
	}
	return n, err
}

func (r *uploadETagReader) etag(length int64, known bool) string {
	if r == nil || !(r.eof || known && r.n == length) {
		return ""
	}
	return quoteETag(hex.EncodeToString(r.h.Sum(nil)))
}

func plaintextPartETag(r io.ReadSeeker) (string, error) {
	h := newUploadETagHash()
	if h == nil {
		return "", nil
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	return quoteETag(hex.EncodeToString(h.Sum(nil))), nil
}

// Part control records are visible to Valkey even when upload metadata is
// encrypted. Seal the plaintext digest under a domain-separated key derived
// from the upload DEK, binding it to this upload and part.
func partETagAEAD(dek []byte) (cipher.AEAD, error) {
	mac := hmac.New(sha256.New, dek)
	_, _ = mac.Write([]byte("s3eg-mpu-client-etag-v1"))
	key := mac.Sum(nil)
	defer zeroBytes(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func partETagAAD(uploadID string, partNumber int32) []byte {
	return []byte(strconv.Itoa(len(uploadID)) + ":" + uploadID + ":" + strconv.FormatInt(int64(partNumber), 10))
}

func sealPartETag(dek []byte, uploadID string, partNumber int32, etag string) (string, error) {
	aead, err := partETagAEAD(dek)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(etag), partETagAAD(uploadID, partNumber))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func openPartETag(dek []byte, uploadID string, partNumber int32, sealed string) (string, error) {
	aead, err := partETagAEAD(dek)
	if err != nil {
		return "", err
	}
	data, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(data) < aead.NonceSize()+aead.Overhead() {
		return "", fmt.Errorf("invalid protected part ETag")
	}
	plain, err := aead.Open(nil, data[:aead.NonceSize()], data[aead.NonceSize():], partETagAAD(uploadID, partNumber))
	if err != nil {
		return "", fmt.Errorf("authenticate protected part ETag: %w", err)
	}
	defer zeroBytes(plain)
	etag := string(plain)
	unquoted := strings.Trim(etag, `"`)
	if len(unquoted) != 32 || etag != quoteETag(unquoted) {
		return "", fmt.Errorf("invalid protected part ETag")
	}
	if _, err := hex.DecodeString(unquoted); err != nil {
		return "", fmt.Errorf("invalid protected part ETag")
	}
	return etag, nil
}
