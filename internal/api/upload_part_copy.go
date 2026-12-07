package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cloud37/s3-encryption-gateway/internal/config"
	"github.com/cloud37/s3-encryption-gateway/internal/crypto"
	"github.com/cloud37/s3-encryption-gateway/internal/mpu"
	"github.com/cloud37/s3-encryption-gateway/internal/s3"
	"github.com/gorilla/mux"
	"github.com/sirupsen/logrus"
)

// SourceClass defines the type of encryption (if any) on the source object
// of an UploadPartCopy request. Each class maps to a distinct strategy in
// handleUploadPartCopy; see docs/adr/0006-upload-part-copy.md §Decision #3.
type SourceClass int

const (
	SourceClassPlaintext SourceClass = iota
	SourceClassChunked
	SourceClassLegacy
	// SourceClassMPUEncrypted is an object that was assembled via the gateway's
	// encrypted multipart upload path (MetaMPUEncrypted = "true"). Its bytes are
	// a concatenation of independently AEAD-encrypted chunks whose DEK + manifest
	// live in the companion .mpu-manifest object. It must be decrypted via
	// decryptMPUObject before being re-encrypted into the destination upload.
	SourceClassMPUEncrypted
)

// String returns the short metric-safe label for a SourceClass.
func (c SourceClass) String() string {
	switch c {
	case SourceClassChunked:
		return "chunked"
	case SourceClassLegacy:
		return "legacy"
	case SourceClassMPUEncrypted:
		return "mpu_encrypted"
	default:
		return "plaintext"
	}
}

// CopySourceMetadata holds classification info for the source object.
type CopySourceMetadata struct {
	Class       SourceClass
	Size        int64
	IsChunked   bool
	IsEncrypted bool
	ChunkedInfo crypto.ChunkedObjectInfo
}

// CopyPartResultXML is the XML response body for UploadPartCopy.
// See https://docs.aws.amazon.com/AmazonS3/latest/API/API_UploadPartCopy.html
type CopyPartResultXML struct {
	XMLName      xml.Name `xml:"CopyPartResult"`
	ETag         string   `xml:"ETag"`
	LastModified string   `xml:"LastModified"`
}

// S3 per-part limits per
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/qfacts.html
const (
	// maxCopySourceSizeBytes is the S3-enforced upper bound on a single
	// UploadPartCopy source when no range is provided (5 GiB).
	maxCopySourceSizeBytes int64 = 5 * 1024 * 1024 * 1024
	// maxCopyPartRangeBytes is the maximum span of a single
	// x-amz-copy-source-range (5 GiB).
	maxCopyPartRangeBytes int64 = 5 * 1024 * 1024 * 1024
)

// handleUploadPartCopy handles UploadPartCopy requests (PUT with
// x-amz-copy-source header on a multipart part URL).
//
// Invariants preserved by this handler (see ADR 0006):
//  1. Destination parts are plaintext (ADR 0002). No per-part encryption.
//  2. Source-bucket READ authorisation is enforced by AuthorizationMiddleware
//     before this handler is reached, and re-enforced by
//     authorizeCopyOperation inside the handler before any backend client is
//     acquired. The copy source is parsed, validated against the caller's
//     credential scope, and rejected with AccessDenied (HTTP 403) before any
//     backend interaction.
//  3. If the destination bucket policy sets RequireEncryption=true and the
//     classified source is plaintext, the handler hard-refuses with 500
//     InternalError (destination-policy / source-mode mismatch) and emits
//     an audit event. This prevents silent security degradation from
//     config drift; see ADR 0006 §"Config Mismatch Detection".
//  4. The legacy fallback path is bounded by Server.MaxLegacyCopySourceBytes
//     (default 256 MiB, opt-out safety posture).
func (h *Handler) handleUploadPartCopy(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if err := rejectSSECustomerCopyOrMPU(r); err != nil {
		h.writeSSEOptionError(w, r, "UploadPartCopy", err, start)
		return
	}
	vars := mux.Vars(r)
	bucket := vars["bucket"]
	key := vars["key"]
	uploadID := vars["uploadId"]
	partNumberStr := vars["partNumber"]

	// These should already be validated in handleUploadPart, but double-check.
	if bucket == "" || key == "" || uploadID == "" || partNumberStr == "" {
		s3Err := ErrInvalidRequest
		s3Err.Resource = r.URL.Path
		h.writeObjectError(w, r, "UploadPartCopy", s3Err, start)
		return
	}

	// Check if multipart uploads are disabled.
	if h.config != nil && h.config.Server.DisableMultipartUploads {
		s3Err := &S3Error{
			Code:       "NotImplemented",
			Message:    "Multipart uploads are disabled",
			Resource:   r.URL.Path,
			HTTPStatus: http.StatusNotImplemented,
		}
		h.writeObjectError(w, r, "UploadPartCopy", s3Err, start)
		return
	}

	// Fail closed if policy requires encrypted MPU but infra is missing.
	if h.mpuGuardMisconfig(w, r, bucket, "PUT", start) {
		return
	}

	partNumber, err := strconv.ParseInt(partNumberStr, 10, 32)
	if err != nil || partNumber < 1 {
		s3Err := &S3Error{
			Code:       "InvalidArgument",
			Message:    "Invalid part number",
			Resource:   r.URL.Path,
			HTTPStatus: http.StatusBadRequest,
		}
		h.writeObjectError(w, r, "UploadPartCopy", s3Err, start)
		return
	}

	ctx := r.Context()
	destinationState, destinationStateErr := h.uploadState(ctx, uploadID)
	if destinationStateErr != nil {
		if h.writeMissingMPUState(w, r, destinationStateErr) {
			return
		}
	}
	destinationEncrypted := destinationState != nil && destinationState.PolicySnapshot.EncryptMultipartUploads
	if destinationEncrypted {
		if identityErr := validateMPURouteIdentity(destinationState, bucket, key); identityErr != nil {
			h.writeObjectError(w, r, "UploadPartCopy", (&S3Error{Code: "NoSuchUpload", Message: identityErr.Error(), Resource: r.URL.Path, HTTPStatus: http.StatusNotFound}), start)
			return
		}
	}

	// Parse x-amz-copy-source header.
	copySource := r.Header.Get("x-amz-copy-source")
	if copySource == "" {
		s3Err := &S3Error{
			Code:       "InvalidArgument",
			Message:    "Missing x-amz-copy-source header",
			Resource:   r.URL.Path,
			HTTPStatus: http.StatusBadRequest,
		}
		h.writeObjectError(w, r, "UploadPartCopy", s3Err, start)
		return
	}

	// V1.0-AUTH-2: enforce the caller's scope for the destination and source
	// buckets here as well, before the handler can acquire a backend client.
	// AuthorizationMiddleware performs the same check before routing, but the
	// handler must not depend on middleware ordering for its security boundary.
	if err := h.authorizeCopyOperation(r, bucket, copySource); err != nil {
		if errors.Is(err, ErrAccessDenied) {
			writeAuthorizationDenied(w, r, h.auditLogger, "bucket_scope")
		} else {
			s3Err := &S3Error{
				Code:       "InvalidArgument",
				Message:    "Invalid x-amz-copy-source header",
				Resource:   r.URL.Path,
				HTTPStatus: http.StatusBadRequest,
			}
			h.writeObjectError(w, r, "UploadPartCopy", s3Err, start)
		}
		return
	}
	srcBucket, srcKey, srcVersionID, err := ParseCopySource(copySource)
	if err != nil {
		s3Err := &S3Error{
			Code:       "InvalidArgument",
			Message:    "Invalid x-amz-copy-source header",
			Resource:   r.URL.Path,
			HTTPStatus: http.StatusBadRequest,
		}
		h.writeObjectError(w, r, "UploadPartCopy", s3Err, start)
		return
	}

	s3Client, err := h.getS3Client(r)
	if err != nil {
		h.logger.WithError(err).Error("Failed to get S3 client")
		h.writeS3ClientError(w, r, err, "PUT", start)
		return
	}

	// Parse optional x-amz-copy-source-range header.
	var srcRange *s3.CopyPartRange
	rangeHeader := r.Header.Get("x-amz-copy-source-range")
	if rangeHeader != "" {
		start64, end64, perr := crypto.ParseHTTPRangeHeader(rangeHeader, -1)
		if perr != nil {
			s3Err := &S3Error{
				Code:       "InvalidArgument",
				Message:    "Invalid x-amz-copy-source-range header",
				Resource:   r.URL.Path,
				HTTPStatus: http.StatusBadRequest,
			}
			h.writeObjectError(w, r, "UploadPartCopy", s3Err, start)
			return
		}
		if end64-start64+1 > maxCopyPartRangeBytes {
			s3Err := &S3Error{
				Code:       "InvalidRequest",
				Message:    "The specified copy-source-range exceeds the maximum allowable size (5 GiB)",
				Resource:   r.URL.Path,
				HTTPStatus: http.StatusBadRequest,
			}
			h.writeObjectError(w, r, "UploadPartCopy", s3Err, start)
			return
		}
		srcRange = &s3.CopyPartRange{
			First: start64,
			Last:  end64,
		}
	}

	// Classify the source object. Scope authorization has already been enforced
	// above; this HeadObject determines the encryption class so the copy can use
	// the correct strategy.
	sourceClass, err := h.classifyCopySource(ctx, s3Client, srcBucket, srcKey, srcVersionID)
	if err != nil {
		if h.writeObjectReadPolicyError(w, r, "UploadPartCopy", srcBucket, srcKey, err, start) {
			return
		}
		if h.writeObjectBackendError(w, r, "UploadPartCopy", err, start) {
			return
		}
		if errors.Is(err, crypto.ErrChunkedObjectIncomplete) || errors.Is(err, crypto.ErrUnsupportedChunkedVersion) || strings.Contains(err.Error(), "chunked manifest") {
			h.writeObjectIntegrityError(w, r, "UploadPartCopy", srcBucket, srcKey, err, start)
			return
		}
		h.recordObjectDecryptFailure(r, srcBucket, srcKey, err)
		s3Err := TranslateError(err, srcBucket, srcKey)
		h.writeObjectErrorForBucket(w, r, "UploadPartCopy", srcBucket, s3Err, start)
		h.logger.WithError(err).WithFields(logrus.Fields{
			"src_bucket": srcBucket,
			"src_key":    srcKey,
		}).Error("Failed to classify copy source")
		// Source-scoped error: record with the source bucket label for
		// debuggability.
		return
	}

	// Enforce 5 GiB cap on source size when no range is provided.
	// S3 requires UploadPartCopy with source > 5 GiB to specify a range.
	if srcRange == nil && sourceClass.Size > 0 && sourceClass.Size > maxCopySourceSizeBytes {
		s3Err := &S3Error{
			Code:       "InvalidRequest",
			Message:    "The specified copy source is larger than the maximum allowable size for a copy source: 5368709120. Specify x-amz-copy-source-range.",
			Resource:   r.URL.Path,
			HTTPStatus: http.StatusBadRequest,
		}
		h.writeObjectError(w, r, "UploadPartCopy", s3Err, start)
		h.metrics.RecordUploadPartCopy(sourceClass.Class.String(), "error", 0, time.Since(start))
		return
	}

	// Destination-policy / source-mode mismatch hard-refusal:
	// if the destination bucket policy mandates encryption but the source
	// is classified as plaintext, refuse. The plaintext fast path would
	// otherwise silently upload unencrypted bytes into a bucket policy says
	// must be encrypted. Per ADR 0006 §"Config Mismatch Detection" and
	// Real-World Cryptography (Wong, 2021) Ch. 16.
	if !destinationEncrypted && sourceClass.Class == SourceClassPlaintext && h.policyManager != nil && h.policyManager.BucketRequiresEncryption(bucket) {
		msg := "Destination bucket requires encryption but copy source is plaintext"
		h.logger.WithFields(logrus.Fields{
			"src_bucket": srcBucket,
			"src_key":    srcKey,
			"dst_bucket": bucket,
			"dst_key":    key,
		}).Error(msg)
		s3Err := &S3Error{
			Code:       "InternalError",
			Message:    "Destination bucket configuration requires encryption but the copy source is not encrypted.",
			Resource:   r.URL.Path,
			HTTPStatus: http.StatusInternalServerError,
		}
		h.writeObjectError(w, r, "UploadPartCopy", s3Err, start)
		// Audit the refusal so operators see config-drift incidents.
		if h.auditLogger != nil {
			h.auditLogger.LogAccessWithMetadata(
				"copy_part_refused", bucket, key,
				getClientIP(r), r.UserAgent(), getRequestID(r),
				false, fmt.Errorf("%s", msg), time.Since(start),
				map[string]interface{}{
					"src_bucket":  srcBucket,
					"src_key":     srcKey,
					"src_version": versionIDValue(srcVersionID),
					"src_mode":    "plaintext",
					"upload_id":   uploadID,
					"part_number": partNumber,
					"reason":      "destination_requires_encryption",
				},
			)
		}
		h.metrics.RecordUploadPartCopy("plaintext", "error", 0, time.Since(start))
		return
	}

	// Execute the appropriate strategy based on source class.
	var (
		copyResult   *s3.CopyPartResult
		strategyErr  error
		bytesCopied  int64
		sourceMode   = sourceClass.Class.String()
		maxLegacyCap = effectiveMaxLegacyCopySourceBytes(h.config)
	)

	// When the destination is an encrypted MPU, the backend-native UploadPartCopy
	// fast path is disabled. All source classes are decrypted and re-encrypted
	// through the destination's per-upload DEK schedule (ADR 0009 §Consequences).
	if destinationEncrypted && destinationState != nil {
		state := destinationState
		if state.StateVersion != mpu.CurrentStateVersion {
			h.metrics.RecordMPUPartClaim("legacy_rejected")
			h.writeObjectError(w, r, "UploadPartCopy", (&S3Error{Code: "OperationAborted", Message: "This encrypted multipart upload predates nonce-safety state; abort it and create a new upload.", Resource: r.URL.Path, HTTPStatus: http.StatusConflict}), start)
			return
		}
		copyResult, bytesCopied, strategyErr = h.uploadPartCopyReencryptMPU(ctx, s3Client, bucket, key, uploadID,
			int32(partNumber), srcBucket, srcKey, srcVersionID, srcRange, sourceClass, maxLegacyCap, maxCopyPartRangeBytes, state)
	} else {
		switch sourceClass.Class {
		case SourceClassPlaintext:
			copyResult, strategyErr = s3Client.UploadPartCopy(ctx, bucket, key, uploadID, int32(partNumber),
				srcBucket, srcKey, srcVersionID, srcRange)
			if strategyErr == nil {
				bytesCopied = plaintextCopiedBytes(srcRange, sourceClass.Size)
			}

		case SourceClassChunked:
			copyResult, bytesCopied, strategyErr = h.uploadPartCopyChunked(ctx, s3Client, bucket, key, uploadID, int32(partNumber),
				srcBucket, srcKey, srcVersionID, srcRange, maxCopyPartRangeBytes, sourceClass.ChunkedInfo)

		case SourceClassLegacy:
			copyResult, bytesCopied, strategyErr = h.uploadPartCopyLegacy(ctx, s3Client, bucket, key, uploadID, int32(partNumber),
				srcBucket, srcKey, srcVersionID, srcRange, sourceClass.Size, maxLegacyCap)

		case SourceClassMPUEncrypted:
			// Copy an MPU-encrypted source into a non-encrypted-MPU destination.
			// Decrypt the source via its manifest and forward the plaintext part.
			copyResult, bytesCopied, strategyErr = h.uploadPartCopyFromMPUSource(ctx, s3Client, bucket, key, uploadID, int32(partNumber),
				srcBucket, srcKey, srcVersionID, srcRange, maxLegacyCap)
		}
	}

	if strategyErr != nil {
		if h.writeObjectReadPolicyError(w, r, "UploadPartCopy", srcBucket, srcKey, strategyErr, start) {
			return
		}
		if h.writeObjectBackendError(w, r, "UploadPartCopy", strategyErr, start) {
			return
		}
		s3Err := TranslateError(strategyErr, bucket, key)
		// Promote sentinel errors to specific S3 codes.
		if isLegacySourceTooLarge(strategyErr) {
			s3Err = &S3Error{
				Code: "InvalidRequest",
				Message: fmt.Sprintf(
					"Legacy-encrypted copy source exceeds the gateway's in-memory cap (%d bytes). "+
						"Migrate the source to chunked encryption, or raise Server.MaxLegacyCopySourceBytes with adequate pod memory.",
					maxLegacyCap),
				Resource:   r.URL.Path,
				HTTPStatus: http.StatusBadRequest,
			}
		} else if isRangeNotSatisfiable(strategyErr) {
			s3Err = &S3Error{
				Code:       "InvalidRange",
				Message:    "The requested range is not satisfiable",
				Resource:   r.URL.Path,
				HTTPStatus: http.StatusRequestedRangeNotSatisfiable,
			}
		} else if errors.Is(strategyErr, errMPUStateUnavailable) {
			// Audit/metrics already recorded in uploadPartCopyReencryptMPU.
			s3Err = &S3Error{
				Code:       "ServiceUnavailable",
				Message:    "Multipart encryption state store unavailable; retry the part upload",
				Resource:   r.URL.Path,
				HTTPStatus: http.StatusServiceUnavailable,
			}
		} else if errors.Is(strategyErr, mpu.ErrPartContentMismatch) || errors.Is(strategyErr, mpu.ErrPartInProgress) || errors.Is(strategyErr, mpu.ErrInvalidPhase) {
			code, status, message, claimResult := copyPartClaimError(strategyErr)
			h.metrics.RecordMPUPartClaim(claimResult)
			s3Err = &S3Error{Code: code, Message: message, Resource: r.URL.Path, HTTPStatus: status}
		}
		h.writeObjectError(w, r, "UploadPartCopy", s3Err, start)
		h.logger.WithError(strategyErr).WithFields(logrus.Fields{
			"bucket":      bucket,
			"key":         key,
			"uploadID":    uploadID,
			"partNumber":  partNumber,
			"srcBucket":   srcBucket,
			"srcKey":      srcKey,
			"source_mode": sourceMode,
			"duration_ms": time.Since(start).Milliseconds(),
		}).Error("UploadPartCopy strategy failed")
		return
	}

	// Log successful copy with structured fields.
	h.logger.WithFields(logrus.Fields{
		"src_bucket":   srcBucket,
		"src_key":      srcKey,
		"src_version":  versionIDValue(srcVersionID),
		"src_range":    formatRangeForLog(srcRange),
		"src_mode":     sourceMode,
		"dst_bucket":   bucket,
		"dst_key":      key,
		"upload_id":    uploadID,
		"part_number":  partNumber,
		"dst_etag":     copyResult.ETag,
		"bytes_copied": bytesCopied,
		"duration_ms":  time.Since(start).Milliseconds(),
	}).Info("UploadPartCopy completed")

	// Record metrics.
	h.metrics.RecordS3Operation(r.Context(), "UploadPartCopy", bucket, time.Since(start))
	h.metrics.RecordUploadPartCopy(sourceMode, "ok", bytesCopied, time.Since(start))

	// Audit the successful copy with full metadata.
	if h.auditLogger != nil {
		auditMetadata := map[string]interface{}{
			"src_bucket":   srcBucket,
			"src_key":      srcKey,
			"src_version":  versionIDValue(srcVersionID),
			"src_mode":     sourceMode,
			"upload_id":    uploadID,
			"part_number":  partNumber,
			"dst_etag":     copyResult.ETag,
			"bytes_copied": bytesCopied,
		}
		if srcRange != nil {
			auditMetadata["src_range"] = map[string]int64{"first": srcRange.First, "last": srcRange.Last}
		}
		h.auditLogger.LogAccessWithMetadata(
			"copy_part", bucket, key,
			getClientIP(r), r.UserAgent(), getRequestID(r),
			true, nil, time.Since(start), auditMetadata,
		)
	}

	// Return CopyPartResult XML.
	result := CopyPartResultXML{
		ETag:         copyResult.ETag,
		LastModified: copyResult.LastModified.UTC().Format("2006-01-02T15:04:05.000Z"),
	}

	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_ = xml.NewEncoder(w).Encode(result)

}

// copyPartClaimError preserves the UploadPart reservation error contract for
// the copy path. Source acquisition may already have happened, but callers
// must not construct destination encryption or mutate the destination.
func copyPartClaimError(err error) (code string, status int, message string, result string) {
	code, status, message, result = "ServiceUnavailable", http.StatusServiceUnavailable, "Multipart encryption state store unavailable; retry the part upload", "mismatch"
	switch {
	case errors.Is(err, mpu.ErrPartContentMismatch):
		code, status, message = "OperationAborted", http.StatusConflict, "Encrypted multipart part content is immutable; abort this upload and create a new upload."
	case errors.Is(err, mpu.ErrPartInProgress):
		code, status, message, result = "OperationAborted", http.StatusConflict, "A conflicting operation is in progress; retry the identical part request.", "in_progress"
	case errors.Is(err, mpu.ErrInvalidStateVersion):
		code, status, message, result = "OperationAborted", http.StatusConflict, "This encrypted multipart upload predates nonce-safety state; abort it and create a new upload.", "legacy_rejected"
	case errors.Is(err, mpu.ErrInvalidPhase):
		code, status, message = "OperationAborted", http.StatusConflict, "Multipart upload lifecycle transition is in progress."
	}
	return
}

// classifyCopySource determines the encryption class of the source object
// using a single HeadObject call. The caller's scope for the source bucket is
// enforced by authorizeCopyOperation before this handler reaches here.
func (h *Handler) classifyCopySource(ctx context.Context, s3Client s3.Client, bucket, key string, versionID *string) (*CopySourceMetadata, error) {
	s3Client = readableParentClient{Client: s3Client, h: h, bucket: bucket, key: key}
	metadata, err := s3Client.HeadObject(ctx, bucket, key, versionID)
	if err != nil {
		return nil, backendObjectError(bucket, key, err)
	}

	sourceClass := &CopySourceMetadata{
		Class: SourceClassPlaintext,
	}

	view, viewErr := h.loadReadableObjectView(bucket, key, versionID, metadata)
	if viewErr != nil {
		return nil, viewErr
	}
	if view.Class.Format == crypto.FormatMPUV1 || view.Class.Format == crypto.FormatMPUV2 {
		// Object was assembled via the gateway's encrypted multipart upload
		// path. Its ciphertext is a concatenation of AEAD-encrypted chunks;
		// the plaintext DEK and manifest live in a companion .mpu-manifest
		// object. Must not be treated as plaintext or legacy ciphertext.
		sourceClass.Class = SourceClassMPUEncrypted
		sourceClass.IsEncrypted = true
	} else {
		if view.Class.Format == crypto.FormatChunkedV1 || view.Class.Format == crypto.FormatChunkedV2 {
			sourceClass.Class = SourceClassChunked
			sourceClass.IsChunked = true
			sourceClass.IsEncrypted = true
			info, err := h.preflightChunkedCompleteness(ctx, s3Client, bucket, key, versionID, metadata)
			if err != nil {
				return nil, err
			}
			sourceClass.ChunkedInfo = info
			if info.Authenticated && info.PlaintextSize <= uint64(^uint64(0)>>1) {
				sourceClass.Size = int64(info.PlaintextSize)
			}
		} else if view.Class.Encrypted {
			sourceClass.Class = SourceClassLegacy
			sourceClass.IsEncrypted = true
		}
	}

	size, sizeErr := h.resolvePlaintextSize(ctx, s3Client, view)
	if sizeErr != nil {
		return nil, sizeErr
	}
	if size.Exact {
		sourceClass.Size = size.Size
	}

	return sourceClass, nil
}

// uploadPartCopyChunked handles UploadPartCopy for chunked-encrypted sources.
// DecryptRange is invoked with absolute plaintext offsets; it seeks within
// the encrypted stream using the manifest carried in metadata. Bounded
// memory: one chunk + transfer buffer (chunk size ≤ 1 MiB per chunked.go).
func (h *Handler) uploadPartCopyChunked(ctx context.Context, s3Client s3.Client,
	dstBucket, dstKey, uploadID string, partNumber int32,
	srcBucket, srcKey string, srcVersionID *string, srcRange *s3.CopyPartRange,
	maxChunkedCap int64, chunkedInfo crypto.ChunkedObjectInfo,
) (*s3.CopyPartResult, int64, error) {

	srcEngine, err := h.getEncryptionEngine(srcBucket)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to get source encryption engine: %w", err)
	}

	srcMetadata, err := s3Client.HeadObject(ctx, srcBucket, srcKey, srcVersionID)
	if err != nil {
		return nil, 0, err
	}

	// Determine plaintext range. When no source range is specified, copy
	// the full object (bounded by plaintext size from metadata).
	view, viewErr := h.loadReadableObjectView(srcBucket, srcKey, srcVersionID, srcMetadata)
	if viewErr != nil {
		return nil, 0, viewErr
	}
	plaintextSize := int64(-1)
	sizeExact := chunkedInfo.Authenticated
	if chunkedInfo.Authenticated && chunkedInfo.PlaintextSize <= uint64(^uint64(0)>>1) {
		plaintextSize = int64(chunkedInfo.PlaintextSize)
	} else {
		resolvedSize, sizeErr := h.resolvePlaintextSize(ctx, s3Client, view)
		if sizeErr != nil {
			return nil, 0, sizeErr
		}
		plaintextSize = resolvedSize.Size
		sizeExact = resolvedSize.Exact
	}
	if !sizeExact && !chunkedInfo.Authenticated {
		return nil, 0, fmt.Errorf("cannot determine plaintext size for chunked source")
	}
	if !sizeExact {
		return nil, 0, fmt.Errorf("cannot determine plaintext size for chunked source")
	}
	var plaintextStart, plaintextEnd int64
	if srcRange != nil {
		plaintextStart = srcRange.First
		plaintextEnd = srcRange.Last
		// Explicit 416 for out-of-range source-range against chunked sources.
		if plaintextSize > 0 && plaintextStart >= plaintextSize {
			return nil, 0, errRangeNotSatisfiable
		}
		// Clamp end to last valid byte (AWS behaviour).
		if plaintextSize > 0 && plaintextEnd >= plaintextSize {
			plaintextEnd = plaintextSize - 1
		}
	} else {
		if plaintextSize <= 0 {
			return nil, 0, fmt.Errorf("cannot determine plaintext size for chunked source")
		}
		plaintextStart = 0
		plaintextEnd = plaintextSize - 1
	}

	// DecryptRange assumes the source reader contains the FULL encrypted
	// object (see range_decrypt.go: it skips startChunk*encryptedChunkSize
	// bytes from the source before decoding). We therefore fetch the full
	// object, not a pre-ranged slice. The memory cost is bounded by the
	// server's MaxLegacyCopySourceBytes cap; chunked streaming keeps peak
	// heap well below the full ciphertext size.
	srcReader, fetchedMetadata, err := s3Client.GetObject(ctx, srcBucket, srcKey, srcVersionID, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to get source object: %w", err)
	}
	defer srcReader.Close()
	if _, err := h.loadReadableObjectView(srcBucket, srcKey, srcVersionID, fetchedMetadata); err != nil {
		return nil, 0, err
	}

	// DecryptRange uses the manifest in metadata to seek within the encrypted
	// stream and emits plaintext for the requested absolute range.
	decryptedReader, _, err := srcEngine.DecryptRange(ctx, crypto.ObjectContext{Bucket: srcBucket, Key: srcKey}, srcReader, srcMetadata, plaintextStart, plaintextEnd)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to decrypt range: %w", err)
	}

	// Buffer into a seekable reader. Required because the backend SDK's SigV4
	// signer must seek the body to compute the payload hash over plaintext HTTP.
	// V1.0-SEC-29: bound the read to maxCopyPartRangeBytes (5 GiB, the S3 per-part
	// maximum). DecryptRange already clips the output to the requested plaintext
	// slice, so a well-formed request will never hit this limit; the guard
	// prevents a crafted or corrupt source from exhausting heap memory.
	decryptedBytes, err := io.ReadAll(io.LimitReader(decryptedReader, maxChunkedCap+1))
	if err != nil {
		return nil, 0, fmt.Errorf("failed to read decrypted range: %w", err)
	}
	if int64(len(decryptedBytes)) > maxChunkedCap {
		return nil, 0, fmt.Errorf("decrypted range exceeds maximum copy-part size (%d bytes)", maxChunkedCap)
	}
	bytesCopied := int64(len(decryptedBytes))
	etag, err := s3Client.UploadPart(ctx, dstBucket, dstKey, uploadID, partNumber, bytes.NewReader(decryptedBytes), &bytesCopied)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to upload part: %w", err)
	}

	return &s3.CopyPartResult{
		ETag:         etag,
		LastModified: time.Now(),
	}, bytesCopied, nil
}

// uploadPartCopyLegacy handles UploadPartCopy for legacy (non-chunked)
// encrypted sources. Must buffer the full object in memory because legacy
// format is a single AEAD stream that cannot be range-decrypted. Bounded
// by Server.MaxLegacyCopySourceBytes (default 256 MiB, opt-out safety
// posture — see ADR 0006 §"Why Legacy Fallback Has a Configurable Cap").
func (h *Handler) uploadPartCopyLegacy(ctx context.Context, s3Client s3.Client,
	dstBucket, dstKey, uploadID string, partNumber int32,
	srcBucket, srcKey string, srcVersionID *string, srcRange *s3.CopyPartRange,
	srcSizeHint int64, maxLegacyCap int64,
) (*s3.CopyPartResult, int64, error) {

	// Pre-flight cap check using the Content-Length from classification if
	// available. Avoids starting a large download we will refuse.
	if srcSizeHint > 0 && srcSizeHint > maxLegacyCap {
		return nil, 0, errLegacySourceTooLarge
	}

	srcEngine, err := h.getEncryptionEngine(srcBucket)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to get source encryption engine: %w", err)
	}

	srcReader, srcMetadata, err := s3Client.GetObject(ctx, srcBucket, srcKey, srcVersionID, nil)
	if err != nil {
		return nil, 0, err
	}
	defer srcReader.Close()
	if _, err := h.loadReadableObjectView(srcBucket, srcKey, srcVersionID, srcMetadata); err != nil {
		return nil, 0, err
	}

	decryptedReader, _, err := srcEngine.Decrypt(ctx, crypto.ObjectContext{Bucket: srcBucket, Key: srcKey}, srcReader, srcMetadata)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to decrypt source object: %w", err)
	}

	// V0.6-PERF-1 / V1.0-SEC-29: intentionally buffered — legacy AEAD is a
	// single-nonce envelope that cannot be authenticated before reading the
	// whole ciphertext (RFC 5116 / *Serious Cryptography, 2nd Ed.* §8.4
	// commit-before-release rule). Streaming is non-trivially incorrect here.
	// The LimitReader caps the allocation at maxLegacyCap+1
	// (Server.MaxLegacyCopySourceBytes, default 256 MiB); reading one byte
	// past the cap lets us distinguish "exactly at limit" from "over limit".
	limited := io.LimitReader(decryptedReader, maxLegacyCap+1)
	plaintextData, err := io.ReadAll(limited)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to read decrypted source: %w", err)
	}
	if int64(len(plaintextData)) > maxLegacyCap {
		return nil, 0, errLegacySourceTooLarge
	}

	if h.logger != nil {
		h.logger.WithFields(logrus.Fields{
			"src_bucket":        srcBucket,
			"src_key":           srcKey,
			"object_size_bytes": len(plaintextData),
			"max_cap_bytes":     maxLegacyCap,
		}).Warn("UploadPartCopy using legacy (non-chunked) source; full-object decryption required (slow path)")
	}

	// Slice the requested range if provided.
	var partData []byte
	if srcRange != nil {
		if srcRange.First >= int64(len(plaintextData)) {
			return nil, 0, errRangeNotSatisfiable
		}
		end := srcRange.Last + 1
		if end > int64(len(plaintextData)) {
			end = int64(len(plaintextData))
		}
		partData = plaintextData[srcRange.First:end]
	} else {
		partData = plaintextData
	}

	partLen := int64(len(partData))
	etag, err := s3Client.UploadPart(ctx, dstBucket, dstKey, uploadID, partNumber, bytes.NewReader(partData), &partLen)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to upload part: %w", err)
	}

	return &s3.CopyPartResult{
		ETag:         etag,
		LastModified: time.Now(),
	}, int64(len(partData)), nil
}

// --- sentinel errors & helpers ---

var (
	errLegacySourceTooLarge = fmt.Errorf("legacy copy source exceeds gateway cap")
	errRangeNotSatisfiable  = fmt.Errorf("range not satisfiable")
	errMPUStateUnavailable  = fmt.Errorf("mpu state store unavailable")
)

func isLegacySourceTooLarge(err error) bool {
	return err != nil && errors.Is(err, errLegacySourceTooLarge)
}

func isRangeNotSatisfiable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errRangeNotSatisfiable) {
		return true
	}
	// Also catch the string emitted by engine.DecryptRange for out-of-range
	// source-range against chunked sources.
	return strings.Contains(err.Error(), "range not satisfiable")
}

// effectiveMaxLegacyCopySourceBytes returns the configured cap, falling back
// to the conservative default (256 MiB) if unconfigured or ≤ 0.
func effectiveMaxLegacyCopySourceBytes(cfg *config.Config) int64 {
	if cfg != nil && cfg.Server.MaxLegacyCopySourceBytes > 0 {
		return cfg.Server.MaxLegacyCopySourceBytes
	}
	return config.DefaultMaxLegacyCopySourceBytes
}

// plaintextCopiedBytes returns the number of plaintext bytes a plaintext-
// fast-path copy transferred. Used for the bytes_total metric. When the
// backend performed the copy and we don't have authoritative sizing, we
// approximate from the range or Content-Length.
func plaintextCopiedBytes(srcRange *s3.CopyPartRange, srcSize int64) int64 {
	if srcRange != nil {
		return srcRange.Last - srcRange.First + 1
	}
	if srcSize > 0 {
		return srcSize
	}
	return 0
}

// formatRangeForLog formats a CopyPartRange for structured logging.
func formatRangeForLog(r *s3.CopyPartRange) string {
	if r == nil {
		return ""
	}
	return fmt.Sprintf("bytes=%d-%d", r.First, r.Last)
}

// versionIDValue dereferences an optional version ID for log/audit output.
func versionIDValue(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

// uploadPartCopyReencryptMPU handles UploadPartCopy when the destination bucket
// has EncryptMultipartUploads=true. It decrypts the source (using the per-class
// strategy) and re-encrypts through the destination's per-upload DEK schedule.
// The backend-native UploadPartCopy fast path is intentionally disabled here
// because it would write unencrypted bytes to an encrypted MPU destination.
func (h *Handler) uploadPartCopyReencryptMPU(
	ctx context.Context,
	s3Client s3.Client,
	dstBucket, dstKey, uploadID string,
	partNumber int32,
	srcBucket, srcKey string,
	srcVersionID *string,
	srcRange *s3.CopyPartRange,
	sourceClass *CopySourceMetadata,
	maxLegacyCap int64,
	maxChunkedCap int64,
	destinationStates ...*mpu.UploadState,
) (*s3.CopyPartResult, int64, error) {
	// Step 1: Obtain the plaintext bytes from the source using the per-class decrypt strategy.
	var plaintextData []byte
	var err error

	switch sourceClass.Class {
	case SourceClassPlaintext:
		var rangeHdr *string
		if srcRange != nil {
			rh := fmt.Sprintf("bytes=%d-%d", srcRange.First, srcRange.Last)
			rangeHdr = &rh
		}
		r, fetchedMetadata, err := s3Client.GetObject(ctx, srcBucket, srcKey, srcVersionID, rangeHdr)
		if err != nil {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: get plaintext source: %w", err)
		}
		defer r.Close()
		if _, err := h.loadReadableObjectView(srcBucket, srcKey, srcVersionID, fetchedMetadata); err != nil {
			return nil, 0, err
		}
		// V1.0-SEC-29: LimitReader caps at maxLegacyCap+1 so we can detect over-limit
		// objects and return errLegacySourceTooLarge rather than exhausting heap.
		plaintextData, err = io.ReadAll(io.LimitReader(r, maxLegacyCap+1))
		if err != nil {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: read plaintext source: %w", err)
		}
		if int64(len(plaintextData)) > maxLegacyCap {
			return nil, 0, errLegacySourceTooLarge
		}

	case SourceClassChunked:
		srcEngine, err := h.getEncryptionEngine(srcBucket)
		if err != nil {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: get src engine: %w", err)
		}
		srcMeta, err := s3Client.HeadObject(ctx, srcBucket, srcKey, srcVersionID)
		if err != nil {
			return nil, 0, err
		}
		view, viewErr := h.loadReadableObjectView(srcBucket, srcKey, srcVersionID, srcMeta)
		if viewErr != nil {
			return nil, 0, viewErr
		}
		if view.Class.Format != crypto.FormatChunkedV1 && view.Class.Format != crypto.FormatChunkedV2 {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: source metadata is not chunked")
		}
		plaintextSize := int64(-1)
		sizeExact := sourceClass.ChunkedInfo.Authenticated
		if sourceClass.ChunkedInfo.Authenticated && sourceClass.ChunkedInfo.PlaintextSize <= uint64(^uint64(0)>>1) {
			plaintextSize = int64(sourceClass.ChunkedInfo.PlaintextSize)
		} else {
			resolvedSize, sizeErr := h.resolvePlaintextSize(ctx, s3Client, view)
			if sizeErr != nil {
				return nil, 0, sizeErr
			}
			plaintextSize = resolvedSize.Size
			sizeExact = resolvedSize.Exact
		}
		if !sizeExact {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: cannot determine plaintext size")
		}
		var pStart, pEnd int64
		if srcRange != nil {
			pStart, pEnd = srcRange.First, srcRange.Last
			if plaintextSize > 0 && pEnd >= plaintextSize {
				pEnd = plaintextSize - 1
			}
		} else {
			if plaintextSize <= 0 {
				return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: cannot determine plaintext size")
			}
			pEnd = plaintextSize - 1
		}
		// DecryptRange expects the source reader to contain the FULL encrypted
		// object — see uploadPartCopyChunked for rationale.
		r, fetchedMetadata, err := s3Client.GetObject(ctx, srcBucket, srcKey, srcVersionID, nil)
		if err != nil {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: get chunked source: %w", err)
		}
		defer r.Close()
		if _, err := h.loadReadableObjectView(srcBucket, srcKey, srcVersionID, fetchedMetadata); err != nil {
			return nil, 0, err
		}
		if plaintextSize <= 0 && srcRange == nil {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: cannot determine plaintext size")
		}
		decR, _, err := srcEngine.DecryptRange(ctx, crypto.ObjectContext{Bucket: srcBucket, Key: srcKey}, r, srcMeta, pStart, pEnd)
		if err != nil {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: decrypt chunked source: %w", err)
		}
		// V1.0-SEC-29: bound to maxCopyPartRangeBytes (5 GiB). DecryptRange already
		// clips output to the requested plaintext slice; this guard prevents a
		// crafted/corrupt source from exhausting heap memory.
		plaintextData, err = io.ReadAll(io.LimitReader(decR, maxChunkedCap+1))
		if err != nil {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: read decrypted chunked source: %w", err)
		}
		if int64(len(plaintextData)) > maxChunkedCap {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: decrypted chunked range exceeds maximum copy-part size (%d bytes)", maxChunkedCap)
		}

	case SourceClassMPUEncrypted:
		// Harbor supplies a plaintext source range for each destination part.
		// Decrypt only that range. Reading the entire staging blob here caused
		// every copy-part request to hit the legacy 256 MiB cap, even though the
		// source itself was an encrypted MPU and each destination part was only
		// 10 MiB.
		plaintextData, err = h.readMPUPlaintextRange(ctx, s3Client, srcBucket, srcKey, srcVersionID, srcRange)
		if err != nil {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: read mpu source range: %w", err)
		}

	case SourceClassLegacy:
		srcEngine, err := h.getEncryptionEngine(srcBucket)
		if err != nil {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: get src engine: %w", err)
		}
		r, srcMeta, err := s3Client.GetObject(ctx, srcBucket, srcKey, srcVersionID, nil)
		if err != nil {
			return nil, 0, err
		}
		defer r.Close()
		if _, err := h.loadReadableObjectView(srcBucket, srcKey, srcVersionID, srcMeta); err != nil {
			return nil, 0, err
		}
		decR, _, err := srcEngine.Decrypt(ctx, crypto.ObjectContext{Bucket: srcBucket, Key: srcKey}, r, srcMeta)
		if err != nil {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: decrypt legacy source: %w", err)
		}
		// V1.0-SEC-29: same rationale as SourceClassPlaintext above — LimitReader
		// ensures the legacy buffering cap is enforced even after decryption.
		plaintextData, err = io.ReadAll(io.LimitReader(decR, maxLegacyCap+1))
		if err != nil {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: read decrypted legacy: %w", err)
		}
		if int64(len(plaintextData)) > maxLegacyCap {
			return nil, 0, errLegacySourceTooLarge
		}
		if srcRange != nil {
			start, end := srcRange.First, srcRange.Last
			if end >= int64(len(plaintextData)) {
				end = int64(len(plaintextData)) - 1
			}
			plaintextData = plaintextData[start : end+1]
		}
	}

	// Step 2: Re-encrypt via the destination MPU DEK schedule.
	var claimStore mpu.StateStore
	var claim mpu.PartClaim
	var reservation mpu.Reservation
	var copyClientETag string
	reservationOwned := false
	if store := h.mpuStateStore; store != nil {
		var state *mpu.UploadState
		if len(destinationStates) > 0 {
			state = destinationStates[0]
		}
		if state == nil {
			var stateErr error
			state, stateErr = h.mpuStateStore.Get(ctx, uploadID)
			if stateErr != nil {
				return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: re-encrypt destination part: get destination state: %w", stateErr)
			}
		}
		if state == nil {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: missing destination state")
		}
		dek, dekErr := h.unwrapMPUDEK(ctx, state, dstBucket, uploadID)
		if dekErr != nil {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: unwrap destination DEK: %w", dekErr)
		}
		claimBytes, claimErr := mpu.ComputePartClaim(dek, partNumber, int64(len(plaintextData)), bytes.NewReader(plaintextData))
		if claimErr != nil {
			zeroBytes(dek)
			return nil, 0, claimErr
		}
		clientETag, etagErr := plaintextPartETag(bytes.NewReader(plaintextData))
		if etagErr != nil {
			zeroBytes(dek)
			return nil, 0, etagErr
		}
		token := make([]byte, 16)
		if _, err := rand.Read(token); err != nil {
			zeroBytes(dek)
			return nil, 0, err
		}
		claim = mpu.PartClaim{PartNumber: partNumber, Claim: base64.RawURLEncoding.EncodeToString(claimBytes[:]), PlainLen: int64(len(plaintextData)), Token: base64.RawURLEncoding.EncodeToString(token)}
		reservation, err = store.ReservePart(ctx, uploadID, claim)
		if err != nil {
			zeroBytes(dek)
			if errors.Is(err, mpu.ErrPartInProgress) {
				h.metrics.RecordMPUPartClaim("lease_active")
			}
			return nil, 0, err
		}
		if reservation.AlreadyDone {
			clientETag = reservation.CommittedETag
			if reservation.CommittedClientETagSealed != "" {
				clientETag, err = openPartETag(dek, uploadID, partNumber, reservation.CommittedClientETagSealed)
				if err != nil {
					zeroBytes(dek)
					return nil, 0, err
				}
			}
			zeroBytes(dek)
			h.metrics.RecordMPUPartClaim("identical")
			return &s3.CopyPartResult{ETag: clientETag, LastModified: time.Now()}, int64(len(plaintextData)), nil
		}
		if clientETag != "" {
			claim.ClientETagSealed, err = sealPartETag(dek, uploadID, partNumber, clientETag)
			if err != nil {
				zeroBytes(dek)
				_ = store.ReleasePart(ctx, uploadID, partNumber, reservation.Token)
				return nil, 0, err
			}
		}
		zeroBytes(dek)
		if reservation.Reacquired {
			h.metrics.RecordMPUPartClaim("lease_reacquired")
		}
		h.metrics.RecordMPUPartClaim("reserved")
		claimStore = store
		reservationOwned = true
		copyClientETag = clientETag
	}
	defer func() {
		if reservationOwned && claimStore != nil {
			// Deterministic pre-upload failures must release the exact token.
			// Release errors never replace the original operation error.
			_ = claimStore.ReleasePart(ctx, uploadID, partNumber, reservation.Token)
		}
	}()
	var encReader io.Reader
	var encLen int64
	encryptStart := time.Now()
	if h.destinationEncryptionReader != nil {
		encReader, encLen, err = h.destinationEncryptionReader(bytes.NewReader(plaintextData), int64(len(plaintextData)))
	} else {
		encReader, encLen, err = h.encryptMPUPart(ctx, dstBucket, uploadID, partNumber, bytes.NewReader(plaintextData), int64(len(plaintextData)))
	}
	if err != nil {
		return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: re-encrypt: %w", err)
	}

	// V0.6-PERF-1: intentionally buffered — the backend SDK requires a seekable
	// body for SigV4 payload hashing over plaintext-HTTP (see Phase D of the
	// PERF-1 plan). encReader is now a streaming mpuEncryptReader (Phase G);
	// buffering it here to obtain a *bytes.Reader is unavoidable without
	// backend streaming-checksum support (D-1, deferred). The allocation is
	// bounded by the validated plaintext source/copy-range cap plus per-chunk
	// authentication overhead; the UploadPart MaxPartBuffer setting is separate.
	encBytes, err := io.ReadAll(encReader)
	if err != nil {
		return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: read re-encrypted part: %w", err)
	}
	if int64(len(encBytes)) != encLen {
		return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: encrypted length mismatch: got %d, expected %d", len(encBytes), encLen)
	}
	lease := 2 * time.Minute
	if h.config != nil && h.config.MultipartState.ReservationLease > 0 {
		lease = h.config.MultipartState.ReservationLease
	}
	if time.Since(encryptStart) >= lease/4 {
		if err := claimStore.RenewPart(ctx, uploadID, partNumber, reservation.Token); err != nil {
			return nil, 0, fmt.Errorf("%w: %v", errMPUStateUnavailable, err)
		}
		h.metrics.RecordMPUPartClaim("lease_renewed")
	}
	// Once UploadPart starts, the backend result is uncertain. Preserve the
	// reservation so a retry cannot race a potentially committed part.
	reservationOwned = false
	etag, err := s3Client.UploadPart(ctx, dstBucket, dstKey, uploadID, partNumber, bytes.NewReader(encBytes), &encLen)
	if err != nil {
		return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: upload re-encrypted part: %w", err)
	}
	if claimStore != nil {
		claim.ETag, claim.EncLen = etag, encLen
		chunkCount := (int64(len(plaintextData)) + int64(crypto.DefaultChunkSize) - 1) / int64(crypto.DefaultChunkSize)
		if chunkCount > math.MaxInt32 {
			return nil, 0, fmt.Errorf("uploadPartCopyReencryptMPU: chunk count overflow")
		}
		claim.ChunkCount = int32(chunkCount) // #nosec G115 -- chunkCount is bounded by MaxInt32 above
		if err := claimStore.CommitPart(ctx, uploadID, claim); err != nil {
			return nil, 0, fmt.Errorf("%w: %v", errMPUStateUnavailable, err)
		}
	}

	if copyClientETag != "" {
		etag = copyClientETag
	}
	return &s3.CopyPartResult{
		ETag:         etag,
		LastModified: time.Now(),
	}, int64(len(plaintextData)), nil
}

// readMPUPlaintextRange decrypts only the requested plaintext range from an
// encrypted MPU source. The manifest maps the range to the minimum complete
// ciphertext chunk span, so memory use is proportional to one copy part.
func (h *Handler) readMPUPlaintextRange(
	ctx context.Context,
	s3Client s3.Client,
	bucket, key string,
	versionID *string,
	srcRange *s3.CopyPartRange,
) ([]byte, error) {
	meta, err := s3Client.HeadObject(ctx, bucket, key, versionID)
	if err != nil {
		return nil, fmt.Errorf("head source: %w", err)
	}
	view, err := h.loadReadableObjectView(bucket, key, versionID, meta)
	if err != nil {
		return nil, err
	}
	if view.Class.Format != crypto.FormatMPUV1 && view.Class.Format != crypto.FormatMPUV2 {
		return nil, fmt.Errorf("source is not an encrypted MPU")
	}
	loaded, err := h.loadMPUManifest(ctx, s3Client, bucket, key, view.Class)
	if err != nil {
		return nil, err
	}
	manifest := loaded.Manifest
	bindingID := loaded.BindingID
	isV2 := loaded.IsV2
	if srcRange == nil {
		srcRange = &s3.CopyPartRange{First: 0, Last: manifest.TotalPlainSize - 1}
	}
	pStart, pEnd, err := crypto.ParseHTTPRangeHeader(
		fmt.Sprintf("bytes=%d-%d", srcRange.First, srcRange.Last), manifest.TotalPlainSize)
	if err != nil {
		return nil, err
	}
	encRange, err := manifest.EncRangeForPlaintextRange(pStart, pEnd)
	if err != nil {
		return nil, err
	}
	backendRange := fmt.Sprintf("bytes=%d-%d", encRange.EncStart, encRange.EncEnd)
	r, fetchedMetadata, err := s3Client.GetObject(ctx, bucket, key, versionID, &backendRange)
	if err != nil {
		return nil, fmt.Errorf("get ciphertext range: %w", err)
	}
	defer r.Close()
	if _, err := h.loadReadableObjectView(bucket, key, versionID, fetchedMetadata); err != nil {
		return nil, err
	}
	ciphertext, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	dek, err := h.unwrapMPUDEKFromManifest(ctx, manifest, bucket, key)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(dek)
	ivPrefix, err := hexToIVPrefix(manifest.IVPrefix)
	if err != nil {
		return nil, err
	}
	uploadIDHash, err := decodeBase64ToFixed32(manifest.UploadIDHash)
	if err != nil {
		return nil, err
	}
	object := crypto.ObjectContext{Bucket: bucket, Key: key}
	if !isV2 {
		return decodeMPUPlaintextRangeV1(ciphertext, manifest, dek, uploadIDHash, ivPrefix, encRange, pStart, pEnd, object)
	}
	return decodeMPUPlaintextRange(ciphertext, manifest, dek, uploadIDHash, ivPrefix, encRange, pStart, pEnd, object, bindingID)
}

func decodeMPUPlaintextRangeV1(ciphertext []byte, manifest *crypto.MultipartManifest, dek []byte, uploadIDHash [32]byte, ivPrefix [12]byte, encRange crypto.MPURangeResult, pStart, pEnd int64, object crypto.ObjectContext) ([]byte, error) {
	const encTagSize = 16
	encChunkSize := manifest.ChunkSize + encTagSize
	var plaintext []byte
	consumed := 0
	for pi := encRange.PartStartIdx; pi <= encRange.PartEndIdx; pi++ {
		part := manifest.Parts[pi]
		first, last := int32(0), part.ChunkCount-1
		if pi == encRange.PartStartIdx {
			first = encRange.ChunkStart
		}
		if pi == encRange.PartEndIdx {
			last = encRange.ChunkEnd
		}
		partLen := int(last-first+1) * encChunkSize
		if pi == encRange.PartEndIdx && last == part.ChunkCount-1 {
			partLen = int(part.EncLen) - int(first)*encChunkSize
		}
		if consumed+partLen > len(ciphertext) {
			return nil, fmt.Errorf("invalid legacy MPU ciphertext span")
		}
		plain, err := crypto.DecryptMPUPartRangeV1(object, ciphertext[consumed:consumed+partLen], dek, uploadIDHash, ivPrefix, part.PartNumber, manifest.ChunkSize, first, manifest.Algorithm)
		if err != nil {
			return nil, err
		}
		plaintext = append(plaintext, plain...)
		consumed += partLen
	}
	base := int64(0)
	for i := 0; i < encRange.PartStartIdx; i++ {
		base += manifest.Parts[i].PlainLen
	}
	base += int64(encRange.ChunkStart) * int64(manifest.ChunkSize)
	start, end := pStart-base, pEnd-base
	if start < 0 || end >= int64(len(plaintext)) || start > end {
		return nil, fmt.Errorf("decrypted legacy range outside plaintext")
	}
	return plaintext[start : end+1], nil
}

// decodeMPUPlaintextRange authenticates and decrypts the complete chunks needed
// for one plaintext range, then trims the result to the requested bytes. The
// caller owns source acquisition and key cleanup; this boundary is the
// SEC-38-specific framing and authentication contract.
func decodeMPUPlaintextRange(ciphertext []byte, manifest *crypto.MultipartManifest, dek []byte, uploadIDHash [32]byte, ivPrefix [12]byte, encRange crypto.MPURangeResult, pStart, pEnd int64, object crypto.ObjectContext, bindingID [16]byte) ([]byte, error) {
	const encTagSize = 16
	encChunkSize := manifest.ChunkSize + encTagSize
	var plaintext []byte
	consumed := 0
	for pi := encRange.PartStartIdx; pi <= encRange.PartEndIdx; pi++ {
		if pi < 0 || pi >= len(manifest.Parts) {
			return nil, fmt.Errorf("manifest part index %d out of range", pi)
		}
		part := manifest.Parts[pi]
		first := int32(0)
		if pi == encRange.PartStartIdx {
			first = encRange.ChunkStart
		}
		last := part.ChunkCount - 1
		if pi == encRange.PartEndIdx {
			last = encRange.ChunkEnd
		}
		partLen := int(part.EncLen) - int(first)*encChunkSize
		if pi != encRange.PartEndIdx || last != part.ChunkCount-1 {
			partLen = int(last-first+1) * encChunkSize
		}
		if partLen < 0 || consumed > len(ciphertext) {
			return nil, fmt.Errorf("invalid ciphertext span for part %d", part.PartNumber)
		}
		if consumed+partLen > len(ciphertext) {
			partLen = len(ciphertext) - consumed
		}
		plain, err := crypto.DecryptMPUPartRange(object, bindingID, ciphertext[consumed:consumed+partLen], dek, uploadIDHash, ivPrefix, part.PartNumber, manifest.ChunkSize, first, manifest.Algorithm)
		if err != nil {
			return nil, err
		}
		plaintext = append(plaintext, plain...)
		consumed += partLen
	}
	base := int64(0)
	for i := 0; i < encRange.PartStartIdx; i++ {
		if i >= len(manifest.Parts) {
			return nil, fmt.Errorf("manifest part index %d out of range", i)
		}
		base += manifest.Parts[i].PlainLen
	}
	base += int64(encRange.ChunkStart) * int64(manifest.ChunkSize)
	start := pStart - base
	end := pEnd - base
	if start < 0 || end >= int64(len(plaintext)) || start > end {
		return nil, fmt.Errorf("decrypted range slice %d-%d outside %d bytes", start, end, len(plaintext))
	}
	return plaintext[start : end+1], nil
}

// uploadPartCopyFromMPUSource handles UploadPartCopy when the source is an
// MPU-encrypted object (SourceClassMPUEncrypted) and the destination is NOT
// an encrypted-MPU bucket. It decrypts the source via its companion manifest
// and uploads the plaintext as a raw UploadPart to the destination.
func (h *Handler) uploadPartCopyFromMPUSource(
	ctx context.Context,
	s3Client s3.Client,
	dstBucket, dstKey, uploadID string,
	partNumber int32,
	srcBucket, srcKey string,
	srcVersionID *string,
	srcRange *s3.CopyPartRange,
	maxCap int64,
) (*s3.CopyPartResult, int64, error) {
	srcMeta, err := s3Client.HeadObject(ctx, srcBucket, srcKey, srcVersionID)
	if err != nil {
		return nil, 0, fmt.Errorf("uploadPartCopyFromMPUSource: head: %w", err)
	}
	if _, err := h.loadReadableObjectView(srcBucket, srcKey, srcVersionID, srcMeta); err != nil {
		return nil, 0, err
	}
	r, fetchedMetadata, err := s3Client.GetObject(ctx, srcBucket, srcKey, srcVersionID, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("uploadPartCopyFromMPUSource: get: %w", err)
	}
	defer r.Close()
	if _, err := h.loadReadableObjectView(srcBucket, srcKey, srcVersionID, fetchedMetadata); err != nil {
		return nil, 0, err
	}

	decR, err := h.decryptMPUObject(ctx, srcBucket, srcKey, srcMeta, r, s3Client)
	if err != nil {
		return nil, 0, fmt.Errorf("uploadPartCopyFromMPUSource: decrypt: %w", err)
	}
	plainData, err := io.ReadAll(io.LimitReader(decR, maxCap+1))
	if err != nil {
		return nil, 0, fmt.Errorf("uploadPartCopyFromMPUSource: read: %w", err)
	}
	if int64(len(plainData)) > maxCap {
		return nil, 0, errLegacySourceTooLarge
	}
	if srcRange != nil {
		start, end := srcRange.First, srcRange.Last
		if end >= int64(len(plainData)) {
			end = int64(len(plainData)) - 1
		}
		plainData = plainData[start : end+1]
	}
	bytesCopied := int64(len(plainData))
	etag, err := s3Client.UploadPart(ctx, dstBucket, dstKey, uploadID, partNumber,
		bytes.NewReader(plainData), &bytesCopied)
	if err != nil {
		return nil, 0, fmt.Errorf("uploadPartCopyFromMPUSource: upload: %w", err)
	}
	return &s3.CopyPartResult{ETag: etag}, bytesCopied, nil
}
