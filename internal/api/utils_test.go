package api

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cloud37/s3-encryption-gateway/internal/config"
	"github.com/cloud37/s3-encryption-gateway/internal/metrics"
	"github.com/gorilla/mux"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"
)

func forwardingHandler(endpoint string, useSSL bool, tls config.BackendTLSConfig) *Handler {
	return &Handler{config: &config.Config{Backend: config.BackendConfig{Endpoint: endpoint, UseSSL: useSSL, TLS: tls}}}
}

func TestForwardToBackend_SchemeLessEndpointHonorsUseSSL(t *testing.T) {
	called := false
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = r.URL.Path == "/wanted"
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()
	h := forwardingHandler(strings.TrimPrefix(backend.URL, "http://"), false, config.BackendTLSConfig{})
	resp, err := h.forwardToBackend(httptest.NewRequest(http.MethodGet, "/wanted", nil))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !called {
		t.Fatal("scheme-less endpoint did not reach backend")
	}
}

func TestForwardToBackend_ExplicitSchemeTakesPrecedence(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer backend.Close()
	resp, err := forwardingHandler(backend.URL, true, config.BackendTLSConfig{}).forwardToBackend(httptest.NewRequest(http.MethodGet, "/", nil))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestForwardToBackend_InvalidEndpointFailsBeforeDispatch(t *testing.T) {
	_, err := forwardingHandler("ftp://backend", false, config.BackendTLSConfig{}).forwardToBackend(httptest.NewRequest(http.MethodGet, "/", nil))
	if err == nil || !strings.Contains(err.Error(), "resolve backend endpoint") {
		t.Fatalf("err=%v", err)
	}
}

func TestForwardToBackend_CustomCATrust(t *testing.T) {
	called := false
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()
	cert := backend.Certificate()
	if cert == nil {
		t.Fatal("TLS server did not expose certificate")
	}
	caFile := t.TempDir() + "/backend-ca.pem"
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParseCertificate(cert.Raw); err != nil {
		t.Fatal(err)
	}
	resp, err := forwardingHandler(backend.URL, false, config.BackendTLSConfig{CAFile: caFile}).forwardToBackend(httptest.NewRequest(http.MethodGet, "/", nil))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !called {
		t.Fatal("raw forwarding did not reach TLS backend")
	}
}

func TestGH462ForwardToBackendProtocol(t *testing.T) {
	for _, tc := range []struct {
		name  string
		force bool
		want  string
	}{{"http2_allowed", false, "HTTP/2.0"}, {"http1_forced", true, "HTTP/1.1"}} {
		t.Run(tc.name, func(t *testing.T) {
			protocol := make(chan string, 1)
			backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				protocol <- r.Proto
				w.WriteHeader(http.StatusOK)
			}))
			backend.EnableHTTP2 = true
			backend.StartTLS()
			defer backend.Close()
			ca := t.TempDir() + "/ca.pem"
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: backend.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			h := forwardingHandler(backend.URL, true, config.BackendTLSConfig{CAFile: ca})
			h.config.Backend.ForceHTTP1 = tc.force
			resp, err := h.forwardToBackend(httptest.NewRequest(http.MethodGet, "/bucket?cors", nil))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if got := <-protocol; got != tc.want {
				t.Fatalf("protocol = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestHandlePassthrough_RedirectNotFollowed(t *testing.T) {
	const requestBody = "sensitive configuration body must not be replayed"
	const responseBody = "<Error><Code>TemporaryRedirect</Code></Error>"
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodPost} {
			for _, sameOrigin := range []bool{true, false} {
				t.Run(fmt.Sprintf("%d/%s/same_origin=%t", status, method, sameOrigin), func(t *testing.T) {
					var destinationCalls atomic.Int32
					var backendCalls atomic.Int32
					var receivedBody, authorization string
					var readErr error
					redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						destinationCalls.Add(1)
						w.WriteHeader(http.StatusOK)
					}))
					defer redirectTarget.Close()
					location := redirectTarget.URL + "/stolen"
					if sameOrigin {
						location = "/stolen"
					}
					backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path == "/stolen" {
							destinationCalls.Add(1)
							w.WriteHeader(http.StatusOK)
							return
						}
						backendCalls.Add(1)
						body, err := io.ReadAll(r.Body)
						receivedBody, readErr = string(body), err
						authorization = r.Header.Get("Authorization")
						w.Header().Set("Location", location)
						w.Header().Set("Content-Type", "application/xml")
						w.WriteHeader(status)
						_, _ = io.WriteString(w, responseBody)
					}))
					defer backend.Close()
					h := forwardingHandler(backend.URL, false, config.BackendTLSConfig{})
					h.config.Backend.AccessKey = "configured-backend-key"
					h.config.Backend.SecretKey = "configured-backend-secret"
					h.metrics = metrics.NewMetricsWithRegistry(prometheus.NewRegistry())
					request := httptest.NewRequest(method, "/bucket?cors", strings.NewReader(requestBody))
					w := httptest.NewRecorder()
					h.handlePassthrough(w, request, "BucketConfiguration", "bucket", "")
					// Closing the backend joins its handlers before reading observations.
					backend.Close()
					if readErr != nil || receivedBody != requestBody || backendCalls.Load() != 1 {
						t.Fatalf("initial request: err=%v body=%q calls=%d", readErr, receivedBody, backendCalls.Load())
					}
					if !strings.Contains(authorization, "Credential=configured-backend-key/") {
						t.Fatalf("expected initial request to be signed with backend credentials, got %q", authorization)
					}
					if destinationCalls.Load() != 0 {
						t.Fatalf("redirect target received %d unauthorized requests", destinationCalls.Load())
					}
					if w.Code != status || w.Header().Get("Location") != location || w.Body.String() != responseBody {
						t.Fatalf("redirect not returned intact: status=%d location=%q body=%q", w.Code, w.Header().Get("Location"), w.Body.String())
					}
				})
			}
		}
	}
}

func TestForwardToBackend_UntrustedCARejected(t *testing.T) {
	var calls atomic.Int32
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()
	caPath, _, _ := genTestCA(t)
	resp, err := forwardingHandler(backend.URL, true, config.BackendTLSConfig{CAFile: caPath}).forwardToBackend(httptest.NewRequest(http.MethodPut, "/bucket/key", strings.NewReader("must not persist")))
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil || calls.Load() != 0 {
		t.Fatalf("untrusted TLS reached backend: err=%v calls=%d", err, calls.Load())
	}
	var unknownCA x509.UnknownAuthorityError
	if !errors.As(err, &unknownCA) {
		t.Fatalf("expected actual CA verification failure, got %v", err)
	}
}

func TestCopyProxyResponse_ReturnsActualBytesWritten(t *testing.T) {
	backendResp := &http.Response{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"Content-Type":      []string{"application/xml"},
			"Connection":        []string{"keep-alive"},
			"Transfer-Encoding": []string{"chunked"},
			"X-Amz-Request-Id":  []string{"test123"},
			"X-Amz-Id-2":        []string{"test456"},
		},
		Body: io.NopCloser(bytes.NewReader([]byte("hello"))),
	}

	w := httptest.NewRecorder()
	bytesCopied, err := copyProxyResponse(w, backendResp)
	if err != nil {
		t.Fatal(err)
	}
	if bytesCopied != 5 {
		t.Fatalf("bytes copied=%d, want 5", bytesCopied)
	}

	result := w.Result()

	if result.StatusCode != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, result.StatusCode)
	}

	if result.Header.Get("Content-Type") != "application/xml" {
		t.Errorf("expected Content-Type application/xml, got %s", result.Header.Get("Content-Type"))
	}

	if result.Header.Get("Connection") != "" {
		t.Errorf("expected Connection to be stripped, got %s", result.Header.Get("Connection"))
	}

	if result.Header.Get("Transfer-Encoding") != "" {
		t.Errorf("expected Transfer-Encoding to be stripped, got %s", result.Header.Get("Transfer-Encoding"))
	}

	if result.Header.Get("X-Amz-Request-Id") != "test123" {
		t.Errorf("expected X-Amz-Request-Id test123, got %s", result.Header.Get("X-Amz-Request-Id"))
	}

	body, _ := io.ReadAll(result.Body)
	if string(body) != "hello" {
		t.Errorf("expected body 'hello', got %q", string(body))
	}
}

// TestCopyProxyResponse_LifecycleHeaders_NotStripped verifies that lifecycle
// response headers x-amz-expiration and x-amz-restore survive copyProxyResponse.
func TestCopyProxyResponse_LifecycleHeaders_NotStripped(t *testing.T) {
	backendResp := &http.Response{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"X-Amz-Expiration": []string{"expiry-date=\"Tue, 01 Jan 2025 00:00:00 GMT\", rule-id=\"expire-rule\""},
			"X-Amz-Restore":    []string{"ongoing-request=\"false\", expiry-date=\"Tue, 01 Jan 2025 00:00:00 GMT\""},
			"Content-Type":     []string{"application/octet-stream"},
		},
		Body: io.NopCloser(bytes.NewReader([]byte("data"))),
	}

	w := httptest.NewRecorder()
	if _, err := copyProxyResponse(w, backendResp); err != nil {
		t.Fatal(err)
	}

	result := w.Result()

	if result.Header.Get("X-Amz-Expiration") == "" {
		t.Error("x-amz-expiration header was stripped by copyProxyResponse")
	}
	if result.Header.Get("X-Amz-Restore") == "" {
		t.Error("x-amz-restore header was stripped by copyProxyResponse")
	}

	exp := result.Header.Get("X-Amz-Expiration")
	if !strings.Contains(exp, "expiry-date") || !strings.Contains(exp, "rule-id") {
		t.Errorf("x-amz-expiration header value looks truncated: %q", exp)
	}
}

// TestHandlePassthrough_LifecycleExpirationHeader_Forwarded verifies that
// x-amz-expiration and x-amz-restore headers from a backend GET response
// pass through the passthrough forwarding path.
func TestHandlePassthrough_LifecycleExpirationHeader_Forwarded(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-amz-expiration", "expiry-date=\"Tue, 01 Jan 2025 00:00:00 GMT\", rule-id=\"expire-rule\"")
		w.Header().Set("x-amz-restore", "ongoing-request=\"false\", expiry-date=\"Tue, 01 Jan 2025 00:00:00 GMT\"")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("data"))
	}))
	defer backend.Close()

	logger := logrus.New()
	logger.SetLevel(logrus.PanicLevel)
	h := &Handler{
		config: &config.Config{
			Backend: config.BackendConfig{
				Endpoint: backend.URL,
				UseSSL:   false,
			},
		},
		logger:  logger,
		metrics: getTestMetrics(),
	}

	req := httptest.NewRequest("GET", "/test-bucket/test-key", nil)
	w := httptest.NewRecorder()
	h.handlePassthrough(w, req, "GetObject", "test-bucket", "test-key")

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	if w.Header().Get("x-amz-expiration") == "" {
		t.Error("x-amz-expiration header was stripped by handlePassthrough")
	}
	if w.Header().Get("x-amz-restore") == "" {
		t.Error("x-amz-restore header was stripped by handlePassthrough")
	}
}

// TestHandlePassthrough_RestoreHeader_Forwarded verifies that x-amz-restore
// header passes through the forwarding path.
func TestHandlePassthrough_RestoreHeader_Forwarded(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-amz-restore", "ongoing-request=\"false\", expiry-date=\"Tue, 01 Jan 2025 00:00:00 GMT\"")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("data"))
	}))
	defer backend.Close()

	logger := logrus.New()
	logger.SetLevel(logrus.PanicLevel)
	h := &Handler{
		config: &config.Config{
			Backend: config.BackendConfig{
				Endpoint: backend.URL,
				UseSSL:   false,
			},
		},
		logger:  logger,
		metrics: getTestMetrics(),
	}

	req := httptest.NewRequest("GET", "/test-bucket/test-key", nil)
	w := httptest.NewRecorder()
	h.handlePassthrough(w, req, "GetObject", "test-bucket", "test-key")

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	if w.Header().Get("x-amz-restore") == "" {
		t.Error("x-amz-restore header was stripped by handlePassthrough")
	}
}

func TestHandlePassthrough_BackendError(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><Error><Code>InternalError</Code><Message>We encountered an internal error. Please try again.</Message></Error>`))
	}))
	defer backend.Close()

	logger := logrus.New()
	logger.SetLevel(logrus.ErrorLevel)
	h := &Handler{
		config: &config.Config{
			Backend: config.BackendConfig{
				Endpoint: backend.URL,
				UseSSL:   false,
			},
		},
		logger:  logger,
		metrics: getTestMetrics(),
	}

	req := httptest.NewRequest("GET", "/test-bucket?location", nil)
	w := httptest.NewRecorder()

	h.handlePassthrough(w, req, "GetBucketLocation", "test-bucket", "")

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected status %d, got %d", http.StatusInternalServerError, w.Code)
	}

	body := w.Body.String()
	if !strings.Contains(body, "<Code>InternalError</Code>") {
		t.Errorf("expected InternalError in response, got: %s", body)
	}
}

func TestHandlePassthrough_RecordsSemanticOperationAndStatus(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer backend.Close()
	reg := prometheus.NewRegistry()
	h := &Handler{config: &config.Config{Backend: config.BackendConfig{Endpoint: backend.URL}}, logger: logrus.New(), metrics: metrics.NewMetricsWithRegistry(reg)}
	router := mux.NewRouter()
	router.Handle("/{bucket}", h.instrumentS3("GetBucketLocation", func(w http.ResponseWriter, r *http.Request) {
		h.handlePassthrough(w, r, "GetBucketLocation", "b", "")
	})).Methods(http.MethodGet)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/b?location", nil))
	if w.Code != http.StatusOK || w.Body.String() != "ok" {
		t.Fatalf("status=%d body=%q", w.Code, w.Body.String())
	}
	if got := gatheredMetricValue(reg, `s3_operations_total{bucket="b",operation="GetBucketLocation"}`); got != 1 {
		t.Fatalf("semantic operations=%v, want 1", got)
	}
	if got := gatheredMetricValue(reg, `s3_client_requests_total{bucket="b",operation="GetBucketLocation",status_code="200"}`); got != 1 {
		t.Fatalf("client requests=%v, want 1", got)
	}
}

func TestHandlePassthrough_ChunkedBackendCountsActualBytesOut(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Del("Content-Length")
		_, _ = w.Write([]byte("chunked"))
	}))
	defer backend.Close()
	reg := prometheus.NewRegistry()
	h := &Handler{config: &config.Config{Backend: config.BackendConfig{Endpoint: backend.URL}}, logger: logrus.New(), metrics: metrics.NewMetricsWithRegistry(reg)}
	router := mux.NewRouter()
	router.Handle("/{bucket}", h.instrumentS3("GetBucketLocation", func(w http.ResponseWriter, r *http.Request) {
		h.handlePassthrough(w, r, "GetBucketLocation", "b", "")
	})).Methods(http.MethodGet)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/b?location", nil))
	if w.Body.String() != "chunked" {
		t.Fatalf("body=%q", w.Body.String())
	}
	if got := gatheredMetricValue(reg, `s3_client_bytes_total{bucket="b",direction="out"}`); got != 7 {
		t.Fatalf("client output bytes=%v, want 7", got)
	}
}

func TestHandlePassthrough_BackendFailureRecordsBadGatewayStatus(t *testing.T) {
	h := &Handler{config: &config.Config{Backend: config.BackendConfig{Endpoint: "http://127.0.0.1:1"}}, logger: logrus.New(), metrics: getTestMetrics()}
	w := httptest.NewRecorder()
	h.handlePassthrough(w, httptest.NewRequest(http.MethodGet, "/b?location", nil), "GetBucketLocation", "b", "")
	if w.Code != http.StatusBadGateway {
		t.Fatalf("status=%d, want 502", w.Code)
	}
}

func TestHandlePassthrough_MetricRecorded(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><LocationConstraint>us-east-1</LocationConstraint></LocationConstraint>`))
	}))
	defer backend.Close()

	logger := logrus.New()
	logger.SetLevel(logrus.ErrorLevel)
	h := &Handler{
		config: &config.Config{
			Backend: config.BackendConfig{
				Endpoint: backend.URL,
				UseSSL:   false,
			},
		},
		logger:  logger,
		metrics: getTestMetrics(),
	}

	req := httptest.NewRequest("GET", "/test-bucket?location", nil)
	w := httptest.NewRecorder()

	h.handlePassthrough(w, req, "GetBucketLocation", "test-bucket", "")

	if w.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, w.Code)
	}

	body := w.Body.String()
	if !strings.Contains(body, "us-east-1") {
		t.Errorf("expected response to contain 'us-east-1', got: %s", body)
	}
}

func TestHandlePassthrough_BackendNotConfigured(t *testing.T) {
	logger := logrus.New()
	logger.SetLevel(logrus.ErrorLevel)
	h := &Handler{
		config:  nil,
		logger:  logger,
		metrics: getTestMetrics(),
	}

	req := httptest.NewRequest("GET", "/test-bucket?location", nil)
	w := httptest.NewRecorder()

	h.handlePassthrough(w, req, "GetBucketLocation", "test-bucket", "")

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected status %d, got %d", http.StatusInternalServerError, w.Code)
	}

	body := w.Body.String()
	if !strings.Contains(body, "<Code>InternalError</Code>") {
		t.Errorf("expected InternalError in response, got: %s", body)
	}
}

// --- getClientIP / getRequestID coverage ------------------------------------

func TestGetClientIP_Fallback(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.168.1.1:12345"
	ip := getClientIP(req)
	if ip == "" {
		t.Error("expected non-empty IP")
	}
}

func TestGetRequestID_FromHeader(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-Request-ID", "req-123")
	id := getRequestID(req)
	if id != "req-123" {
		t.Errorf("expected req-123, got %s", id)
	}
}

func TestGetRequestID_Empty(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	id := getRequestID(req)
	if id != "" {
		t.Errorf("expected empty, got %s", id)
	}
}

// --- validateTags unit tests (V1.0-S3-1 coverage gap) -----------------------

func TestValidateTags_Empty_ReturnsNil(t *testing.T) {
	if err := validateTags(""); err != nil {
		t.Errorf("expected nil for empty tags, got %v", err)
	}
}

func TestValidateTags_ValidTags_ReturnsNil(t *testing.T) {
	err := validateTags("key1=val1&key2=val2&key3=abc123ABC")
	if err != nil {
		t.Errorf("expected nil for valid tags, got %v", err)
	}
}

func TestValidateTags_TooManyTags_ReturnsError(t *testing.T) {
	tags := "k0=v0"
	for i := 1; i <= 11; i++ {
		tags += fmt.Sprintf("&k%d=v%d", i, i)
	}
	err := validateTags(tags)
	if err == nil {
		t.Fatal("expected error for >10 tags")
	}
	if !strings.Contains(err.Error(), "too many tags") {
		t.Errorf("expected 'too many tags' error, got: %v", err)
	}
}

func TestValidateTags_KeyTooLong_ReturnsError(t *testing.T) {
	key := strings.Repeat("a", 129)
	err := validateTags(key + "=val")
	if err == nil {
		t.Fatal("expected error for key >128 chars")
	}
	if !strings.Contains(err.Error(), "tag key too long") {
		t.Errorf("expected 'tag key too long' error, got: %v", err)
	}
}

func TestValidateTags_ValueTooLong_ReturnsError(t *testing.T) {
	val := strings.Repeat("b", 257)
	err := validateTags("key=" + val)
	if err == nil {
		t.Fatal("expected error for value >256 chars")
	}
	if !strings.Contains(err.Error(), "tag value too long") {
		t.Errorf("expected 'tag value too long' error, got: %v", err)
	}
}

func TestValidateTags_InvalidChars_Key_ReturnsError(t *testing.T) {
	err := validateTags("key with spaces=val") // spaces not allowed
	if err == nil {
		t.Fatal("expected error for invalid key chars")
	}
	if !strings.Contains(err.Error(), "invalid characters") {
		t.Errorf("expected 'invalid characters' error, got: %v", err)
	}
}

func TestValidateTags_InvalidChars_Value_ReturnsError(t *testing.T) {
	err := validateTags("key=val with spaces") // spaces not allowed
	if err == nil {
		t.Fatal("expected error for invalid value chars")
	}
	if !strings.Contains(err.Error(), "invalid characters") {
		t.Errorf("expected 'invalid characters' error, got: %v", err)
	}
}

func TestValidateTags_InvalidFormat_ReturnsError(t *testing.T) {
	// Malformed query string: stray '%' causes url.ParseQuery to fail.
	err := validateTags("key=val%ZZ")
	if err == nil {
		t.Fatal("expected error for malformed tagging header")
	}
}

// --- isValidTagChars unit tests ---------------------------------------------

func TestIsValidTagChars_ValidChars_ReturnsTrue(t *testing.T) {
	if !isValidTagChars("abc123ABC+=-._:/") {
		t.Error("expected true for valid characters")
	}
}

func TestIsValidTagChars_InvalidChars_ReturnsFalse(t *testing.T) {
	if isValidTagChars("hello world") {
		t.Error("expected false for string with spaces")
	}
	if isValidTagChars("test@domain") {
		t.Error("expected false for string with @")
	}
	if isValidTagChars("foo\tbar") {
		t.Error("expected false for string with tab")
	}
	// Empty string is trivially valid (no invalid characters found).
	// The function returns true for empty input.
}

// --- passthrough edge case (backend errors) ----------------------------------

// TestHandlePassthrough_BackendConnectionRefused verifies the gateway returns
// a BadGateway error when the backend is unreachable.
func TestHandlePassthrough_BackendConnectionRefused(t *testing.T) {
	// Use a local port that nothing is listening on.
	logger := logrus.New()
	logger.SetLevel(logrus.PanicLevel)
	h := &Handler{
		config: &config.Config{
			Backend: config.BackendConfig{
				Endpoint: "http://127.0.0.1:1", // Port 1 is reserved; connection will be refused
				UseSSL:   false,
			},
		},
		logger:  logger,
		metrics: getTestMetrics(),
	}

	// GET request that triggers the generic passthrough path.
	req := httptest.NewRequest("GET", "/test-bucket/test-key", nil)
	w := httptest.NewRecorder()
	h.handlePassthrough(w, req, "GetObject", "test-bucket", "test-key")

	if w.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 BadGateway, got %d: %s", w.Code, w.Body.String())
	}
}

// TestHandlePassthrough_StripsClientAuthAndReSigns verifies that
// handlePassthrough strips the client's Authorization header and re-signs the
// request with backend credentials before forwarding to the backend.
// Regression test for the passthrough path breaking when the client sends an
// Authorization header (which is always the case since V1.0-AUTH-1).
func TestHandlePassthrough_StripsClientAuthAndReSigns(t *testing.T) {
	backendAccessKey := "backend-access-key"
	backendSecretKey := "backend-secret-key"

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authz := r.Header.Get("Authorization")
		if authz == "" {
			t.Error("backend received no Authorization header; expected gateway-signed request")
		}
		if !strings.Contains(authz, "Credential="+backendAccessKey) {
			t.Errorf("backend Authorization missing expected backend credential %q, got %q", backendAccessKey, authz)
		}
		if strings.Contains(authz, "client-access-key") {
			t.Error("backend Authorization still contains client access key; client auth was not stripped")
		}
		if r.Header.Get("X-Amz-Date") == "" {
			t.Error("backend missing X-Amz-Date header; request was not re-signed")
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	defer backend.Close()

	logger := logrus.New()
	logger.SetLevel(logrus.PanicLevel)
	h := &Handler{
		config: &config.Config{
			Backend: config.BackendConfig{
				Endpoint:  backend.URL,
				AccessKey: backendAccessKey,
				SecretKey: backendSecretKey,
				Region:    "us-east-1",
				UseSSL:    false,
			},
		},
		logger:  logger,
		metrics: getTestMetrics(),
	}

	req := httptest.NewRequest("GET", "/test-bucket?uploads", nil)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=client-access-key/20260610/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=abc123")
	req.Header.Set("X-Amz-Date", "20260610T000000Z")
	req.Header.Set("X-Amz-Content-Sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

	w := httptest.NewRecorder()
	h.handlePassthrough(w, req, "ListMultipartUploads", "test-bucket", "")

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}

func TestHandlePassthrough_StripsSigV2QueryAuthAndPreservesBareSubresource(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		for _, name := range []string{"AWSAccessKeyId", "Expires", "Signature", "Date"} {
			if q.Has(name) {
				t.Errorf("backend received client SigV2 parameter %q", name)
			}
		}
		if r.URL.RawQuery != "tagging" {
			t.Errorf("RawQuery = %q, want bare tagging selector", r.URL.RawQuery)
		}
		if r.Header.Get("Authorization") == "" {
			t.Error("backend received no gateway authorization")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	h := &Handler{
		config: &config.Config{Backend: config.BackendConfig{
			Endpoint: backend.URL, AccessKey: "backend-access-key", SecretKey: "backend-secret-key", Region: "us-east-1",
		}},
		logger:  logrus.New(),
		metrics: getTestMetrics(),
	}
	h.logger.SetLevel(logrus.PanicLevel)
	req := httptest.NewRequest("PUT", "/bucket/key?tagging&AWSAccessKeyId=client&Expires=1893456000&Signature=sig", strings.NewReader("body"))
	req.Header.Set("Content-Type", "application/xml")

	w := httptest.NewRecorder()
	h.handlePassthrough(w, req, "PutObjectTagging", "bucket", "key")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
}

// TestHandlePassthrough_NegativeContentLength_NoPanic verifies that a backend
// response with ContentLength == -1 (chunked encoding, no Content-Length
// header) does not trigger a Prometheus counter panic.
func TestHandlePassthrough_NegativeContentLength_NoPanic(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><ListMultipartUploadsResult/>`))
	}))
	defer backend.Close()

	logger := logrus.New()
	logger.SetLevel(logrus.PanicLevel)
	h := &Handler{
		config: &config.Config{
			Backend: config.BackendConfig{
				Endpoint:  backend.URL,
				AccessKey: "ak",
				SecretKey: "sk",
				Region:    "us-east-1",
				UseSSL:    false,
			},
		},
		logger:  logger,
		metrics: getTestMetrics(),
	}

	req := httptest.NewRequest("GET", "/test-bucket?uploads", nil)
	w := httptest.NewRecorder()

	// This must not panic even though httptest.ResponseRecorder reports
	// ContentLength -1 for chunked responses without an explicit header.
	h.handlePassthrough(w, req, "ListMultipartUploads", "test-bucket", "")

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
}
