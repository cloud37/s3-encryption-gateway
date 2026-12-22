package api

import (
	"bytes"
	"crypto/md5" // #nosec G501 -- S3 Content-MD5 interoperability header
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/credentials"
	backends3 "github.com/cloud37/s3-encryption-gateway/internal/s3"
	"github.com/cloud37/s3-encryption-gateway/internal/util"
)

const maxBucketConfigurationBody int64 = 1 << 20

// ipExtractor is the shared IP extractor instance configured with trusted proxies.
// It is set during server initialization via SetIPExtractor.
var ipExtractor atomic.Pointer[util.IPExtractor]

// SetIPExtractor sets the global IP extractor instance.
// This should be called once during server initialization.
func SetIPExtractor(extractor *util.IPExtractor) {
	ipExtractor.Store(extractor)
}

// getClientIP extracts the client IP address from the request.
// If an IP extractor is configured, it uses trusted proxy-aware extraction.
// Otherwise, falls back to the legacy behavior.
func getClientIP(r *http.Request) string {
	if ext := ipExtractor.Load(); ext != nil {
		return ext.GetClientIP(r)
	}

	// Fallback: use RemoteAddr directly (fail-safe)
	return util.ExtractIP(r.RemoteAddr)
}

// getRequestID extracts or generates a request ID from the request.
func getRequestID(r *http.Request) string {
	// Check for existing request ID header
	if rid := r.Header.Get("X-Request-ID"); rid != "" {
		return rid
	}

	// Could generate a new one, but for now return empty if not present
	return ""
}

// validateTags validates the x-amz-tagging header value.
// Format: URL-encoded key=value pairs, separated by &
// Limits: max 10 tags, key len 128, value len 256, specific charset
func validateTags(tagging string) error {
	if tagging == "" {
		return nil
	}

	tags, err := url.ParseQuery(tagging)
	if err != nil {
		return fmt.Errorf("invalid tagging format: %w", err)
	}

	// Count total tags (keys)
	if len(tags) > 10 {
		return fmt.Errorf("too many tags: max 10 allowed")
	}

	for k, vs := range tags {
		if len(k) > 128 {
			return fmt.Errorf("tag key too long: %s", k)
		}
		// Validate charset for key
		if !isValidTagChars(k) {
			return fmt.Errorf("invalid characters in tag key: %s", k)
		}

		for _, v := range vs {
			if len(v) > 256 {
				return fmt.Errorf("tag value too long: %s", v)
			}
			// Validate charset for value
			if !isValidTagChars(v) {
				return fmt.Errorf("invalid characters in tag value: %s", v)
			}
		}
	}
	return nil
}

// isValidTagChars checks if the string contains only allowed characters for S3 tags.
// Allowed: a-z, A-Z, 0-9, + - = . _ : /
func isValidTagChars(s string) bool {
	for _, c := range s {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '+' || c == '-' || c == '=' || c == '.' || c == '_' || c == ':' || c == '/') {
			return false
		}
	}
	return true
}

// ErrBackendNotConfigured is returned when the backend endpoint has not been configured.
var ErrBackendNotConfigured = errors.New("backend not configured")

// hopByHopHeaders lists HTTP headers that must not be forwarded by a proxy.
var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

// removeHopByHopHeaders also removes every field nominated by Connection,
// including otherwise end-to-end S3 headers. Match case-insensitively so this
// boundary is safe for both net/http requests and programmatically built ones.
func removeHopByHopHeaders(headers http.Header) {
	blocked := make(map[string]struct{}, len(hopByHopHeaders))
	for _, name := range hopByHopHeaders {
		blocked[strings.ToLower(name)] = struct{}{}
	}
	for name, values := range headers {
		if !strings.EqualFold(name, "Connection") {
			continue
		}
		for _, value := range values {
			for _, token := range strings.Split(value, ",") {
				if token = strings.TrimSpace(token); token != "" {
					blocked[strings.ToLower(token)] = struct{}{}
				}
			}
		}
	}
	for name := range headers {
		if _, drop := blocked[strings.ToLower(name)]; drop {
			delete(headers, name)
		}
	}
}

// backendRequestHeaders is an S3 request allow-list, not a generic HTTP proxy
// policy. Proxy identity, cookies, tracing, and arbitrary client headers must
// never reach the backend or become part of its SigV4 signature. Authentication
// is regenerated below; body framing belongs to the new outbound request.
func backendRequestHeaders(incoming http.Header) http.Header {
	clean := incoming.Clone()
	removeHopByHopHeaders(clean)
	result := make(http.Header)
	for name, values := range clean {
		lower := strings.ToLower(name)
		switch lower {
		case "authorization", "x-amz-content-sha256", "x-amz-date", "x-amz-security-token":
			continue
		case "content-type", "content-md5", "cache-control", "content-disposition", "content-encoding", "content-language", "expires",
			"if-match", "if-none-match", "if-modified-since", "if-unmodified-since", "if-range", "range",
			"origin", "access-control-request-method", "access-control-request-headers":
			// S3 content, conditional, range, and CORS request semantics.
		default:
			if !strings.HasPrefix(lower, "x-amz-") {
				continue
			}
		}
		canonical := http.CanonicalHeaderKey(name)
		result[canonical] = append(result[canonical], values...)
	}
	return result
}

// copyProxyResponse copies the status code, filtered headers, and body from an
// upstream HTTP response to the client ResponseWriter. Hop-by-hop headers are
// stripped before copying.
func copyProxyResponse(w http.ResponseWriter, resp *http.Response) (int64, error) {
	removeHopByHopHeaders(resp.Header)
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	return io.Copy(w, resp.Body)
}

// forwardToBackend creates and sends a request to the configured S3 backend.
// It builds the backend URL from h.config.Backend.Endpoint, preserves the
// original path and query, keeps only end-to-end S3 request headers, replaces
// Host with the backend hostname, and derives Content-Length from the body.
// Sanitization happens before signing without modifying inbound headers.
// A minimal http.Client with TLS 1.2 minimum is used. The raw *http.Response is
// returned directly without writing to the ResponseWriter.
func (h *Handler) forwardToBackend(r *http.Request) (*http.Response, error) {
	if h.config == nil || h.config.Backend.Endpoint == "" {
		return nil, ErrBackendNotConfigured
	}

	u, err := backends3.ResolveEndpoint(h.config.Backend.Endpoint, h.config.Backend.UseSSL)
	if err != nil {
		return nil, fmt.Errorf("resolve backend endpoint: %w", err)
	}
	u = u.Clone()
	u.Path = r.URL.Path
	u.RawQuery = r.URL.RawQuery

	var bodyBytes []byte
	if r.Body != nil {
		var err error
		bodyBytes, err = io.ReadAll(r.Body)
		if err != nil {
			return nil, fmt.Errorf("failed to read request body: %w", err)
		}
		r.Body.Close()
	}

	proxyReq, err := http.NewRequestWithContext(r.Context(), r.Method, u.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("failed to create proxy request: %w", err)
	}
	proxyReq.Header = backendRequestHeaders(r.Header)
	proxyReq.Host = u.Host
	// backendRequestHeaders strips client authentication headers; also remove
	// query authentication artifacts so the gateway can re-sign with its
	// own backend credentials. Forwarding the client's Authorization header (or
	// presigned query parameters) to the backend is never correct: the client's
	// signature is bound to the original Host header and will fail against the
	// backend. V1.0-AUTH-1 removed useClientCredentials; the gateway always
	// authenticates to the backend with configured credentials.
	if proxyReq.URL != nil {
		presignedParams := map[string]struct{}{
			// SigV2 query authentication must not reach the backend alongside the
			// gateway's SigV4 Authorization header.
			"AWSAccessKeyId":       {},
			"Expires":              {},
			"Signature":            {},
			"Date":                 {},
			"X-Amz-Signature":      {},
			"X-Amz-Credential":     {},
			"X-Amz-Date":           {},
			"X-Amz-Expires":        {},
			"X-Amz-SignedHeaders":  {},
			"X-Amz-Algorithm":      {},
			"X-Amz-Security-Token": {},
		}
		proxyReq.URL.RawQuery = stripClientAuthQuery(proxyReq.URL.RawQuery, presignedParams)
	}

	proxyReq.ContentLength = int64(len(bodyBytes))

	if h.config.Backend.AccessKey != "" {
		bodyHash := sha256.Sum256(bodyBytes)
		payloadHash := hex.EncodeToString(bodyHash[:])

		credsProvider := credentials.NewStaticCredentialsProvider(h.config.Backend.AccessKey, h.config.Backend.SecretKey, "")
		credsVal, err := credsProvider.Retrieve(r.Context())
		if err != nil {
			return nil, fmt.Errorf("failed to get backend credentials: %v", err)
		}
		proxyReq.Header.Set("X-Amz-Content-Sha256", payloadHash)
		signer := v4.NewSigner()
		region := h.config.Backend.Region
		if region == "" {
			region = "us-east-1"
		}
		if err := signer.SignHTTP(r.Context(), credsVal, proxyReq, payloadHash, "s3", region, time.Now()); err != nil {
			return nil, fmt.Errorf("sign backend request: %w", err)
		}
		// The AWS signer normalizes bare query selectors to `key=`. Restore the
		// wire form because several S3-compatible backends distinguish `?tagging`
		// from `?tagging=` while signing canonicalizes them equivalently.
		proxyReq.URL.RawQuery = stripClientAuthQuery(r.URL.RawQuery, map[string]struct{}{
			"AWSAccessKeyId": {}, "Expires": {}, "Signature": {}, "Date": {},
			"X-Amz-Signature": {}, "X-Amz-Credential": {}, "X-Amz-Date": {},
			"X-Amz-Expires": {}, "X-Amz-SignedHeaders": {}, "X-Amz-Algorithm": {}, "X-Amz-Security-Token": {},
		})
	}

	transport := h.proxyTransport
	if transport == nil {
		transport, err = backends3.NewBackendHTTPTransport(h.config.Backend.TLS, h.config.Backend.ForceHTTP1)
		if err != nil {
			return nil, fmt.Errorf("build backend transport: %w", err)
		}
	}
	client := &http.Client{
		Transport: transport,
		// The configured backend is the only authorized destination. Return
		// redirects unchanged instead of changing targets or replaying bodies.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(proxyReq) // #nosec G704 -- host/scheme come only from operator backend config; requests supply path/query and redirects are disabled
	if err != nil {
		return nil, fmt.Errorf("send backend request: %w", err)
	}
	return resp, nil
}

// stripClientAuthQuery removes client authentication fields without changing
// remaining query tokens, including bare S3 subresource selectors.
func stripClientAuthQuery(rawQuery string, authParams map[string]struct{}) string {
	parts := strings.Split(rawQuery, "&")
	kept := parts[:0]
	for _, part := range parts {
		name, _, _ := strings.Cut(part, "=")
		decodedName, err := url.QueryUnescape(name)
		if err == nil {
			if _, remove := authParams[decodedName]; remove {
				continue
			}
		}
		kept = append(kept, part)
	}
	return strings.Join(kept, "&")
}

// handlePassthrough is a generic passthrough wrapper that forwards a request to
// the backend and copies the response back to the client. On failure it writes
// an appropriate S3Error XML response and records a metric. On success it calls
// copyProxyResponse and records a metric with the response status code. If an
// audit logger is configured an audit event is emitted for every invocation.
func (h *Handler) handlePassthrough(w http.ResponseWriter, r *http.Request, operation, bucket, key string) {
	h.handlePassthroughWithBodyLimit(w, r, operation, bucket, key, 0)
}

func (h *Handler) handlePassthroughWithBodyLimit(w http.ResponseWriter, r *http.Request, operation, bucket, key string, maxBody int64) {
	start := time.Now()
	if maxBody > 0 && r.Body != nil {
		if r.ContentLength > maxBody {
			(&S3Error{Code: "InvalidRequest", Message: "The request body is too large.", Resource: r.URL.Path, HTTPStatus: http.StatusBadRequest}).WriteXML(w)
			if !gatewayLifecycleAccountingOwned(r) {
				h.metrics.RecordHTTPRequest(r.Context(), r.Method, r.URL.Path, http.StatusBadRequest, time.Since(start), 0)
			}
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
		_ = r.Body.Close()
		if err != nil || int64(len(body)) > maxBody {
			(&S3Error{Code: "InvalidRequest", Message: "The request body is too large.", Resource: r.URL.Path, HTTPStatus: http.StatusBadRequest}).WriteXML(w)
			if !gatewayLifecycleAccountingOwned(r) {
				h.metrics.RecordHTTPRequest(r.Context(), r.Method, r.URL.Path, http.StatusBadRequest, time.Since(start), 0)
			}
			if h.auditLogger != nil && !gatewayLifecycleAccountingOwned(r) {
				err := fmt.Errorf("request body exceeds %d bytes", maxBody)
				if operation == "CreateBucket" || operation == "DeleteBucket" {
					h.auditManagement(r, operation, bucket, false, err)
				} else {
					h.auditLogger.LogAccess(operation, bucket, key, getClientIP(r), r.UserAgent(), getRequestID(r), false, err, time.Since(start))
				}
			}
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		if operation == "PutBucketLifecycle" && r.Header.Get("Content-MD5") == "" {
			digest := md5.Sum(body) // #nosec G401 -- required by S3 lifecycle APIs
			r.Header.Set("Content-MD5", base64.StdEncoding.EncodeToString(digest[:]))
		}
	}

	resp, err := h.forwardToBackend(r)
	if err != nil {
		var s3Err *S3Error
		if errors.Is(err, ErrBackendNotConfigured) {
			s3Err = &S3Error{
				Code:       "InternalError",
				Message:    "We encountered an internal error. Please try again.",
				Resource:   r.URL.Path,
				HTTPStatus: http.StatusInternalServerError,
			}
		} else {
			s3Err = &S3Error{
				Code:       "BadGateway",
				Message:    "The upstream S3 backend returned an error.",
				Resource:   r.URL.Path,
				HTTPStatus: http.StatusBadGateway,
			}
		}
		s3Err.WriteXML(w)
		if !gatewayLifecycleAccountingOwned(r) {
			h.metrics.RecordHTTPRequest(r.Context(), r.Method, r.URL.Path, s3Err.HTTPStatus, time.Since(start), 0)
			h.metrics.RecordS3Error(r.Context(), operation, bucket, s3Err.Code)
		}
		if h.auditLogger != nil && !gatewayLifecycleAccountingOwned(r) {
			if operation == "CreateBucket" || operation == "DeleteBucket" {
				h.auditManagement(r, operation, bucket, false, err)
			} else {
				h.auditLogger.LogAccess(operation, bucket, key, getClientIP(r), r.UserAgent(), getRequestID(r), false, err, time.Since(start))
			}
		}
		return
	}
	defer resp.Body.Close()

	bytesOut, copyErr := copyProxyResponse(w, resp)
	if !gatewayLifecycleAccountingOwned(r) {
		h.metrics.RecordHTTPRequest(r.Context(), r.Method, r.URL.Path, resp.StatusCode, time.Since(start), bytesOut)
		h.metrics.RecordS3Operation(r.Context(), operation, bucket, time.Since(start))
		if resp.StatusCode >= http.StatusBadRequest {
			h.metrics.RecordS3Error(r.Context(), operation, bucket, strconv.Itoa(resp.StatusCode))
		}
		if copyErr != nil {
			h.metrics.RecordS3Error(r.Context(), operation, bucket, "client_stream")
		}
	}
	if h.auditLogger != nil && !gatewayLifecycleAccountingOwned(r) {
		if operation == "CreateBucket" || operation == "DeleteBucket" {
			h.auditManagement(r, operation, bucket, true, nil)
		} else {
			h.auditLogger.LogAccess(operation, bucket, key, getClientIP(r), r.UserAgent(), getRequestID(r), true, nil, time.Since(start))
		}
	}
}

// countingReader wraps an io.Reader and counts how many bytes have been read.
// It is used in handlePutObject to measure ciphertext length when the plaintext
// size was not known before encryption (e.g. chunked transfer encoding with no
// Content-Length). The count n is safe to read after the wrapped reader reaches
// EOF; concurrent access is not supported.
type countingReader struct {
	r io.Reader
	n int64
}

func newCountingReader(r io.Reader) *countingReader {
	return &countingReader{r: r}
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
