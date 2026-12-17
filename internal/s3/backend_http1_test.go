package s3

import (
	"bytes"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloud37/s3-encryption-gateway/internal/config"
	"github.com/stretchr/testify/require"
)

type protocolObservation struct {
	protocol string
	query    string
	body     string
}

func TestGH462BackendProtocolSDKAndProxy(t *testing.T) {
	t.Setenv("BACKEND_ACCESS_KEY", "key")
	t.Setenv("BACKEND_SECRET_KEY", "secret")
	t.Setenv("ENCRYPTION_PASSWORD", "password")
	old, present := os.LookupEnv("BACKEND_FORCE_HTTP1")
	require.NoError(t, os.Unsetenv("BACKEND_FORCE_HTTP1"))
	t.Cleanup(func() {
		if present {
			_ = os.Setenv("BACKEND_FORCE_HTTP1", old)
		} else {
			_ = os.Unsetenv("BACKEND_FORCE_HTTP1")
		}
	})
	for _, tc := range []struct {
		name       string
		backendYML string
		http2      bool
		want       string
	}{
		{"default_http2_server", "", true, "HTTP/1.1"},
		{"opt_out_http2_server", "backend:\n  force_http1: false\n", true, "HTTP/2.0"},
		{"opt_out_http1_server", "backend:\n  force_http1: false\n", false, "HTTP/1.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observed := make(chan protocolObservation, 4)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				observed <- protocolObservation{r.Proto, r.URL.RawQuery, string(body)}
				w.Header().Set("ETag", `"etag"`)
				w.WriteHeader(http.StatusOK)
			}))
			server.EnableHTTP2 = tc.http2
			server.StartTLS()
			t.Cleanup(server.Close)
			ca := filepath.Join(t.TempDir(), "ca.pem")
			require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
			path := filepath.Join(t.TempDir(), "config.yaml")
			yaml := "auth:\n  credentials:\n    - access_key: gateway\n      secret_key: secret\n" + tc.backendYML
			require.NoError(t, os.WriteFile(path, []byte(yaml), 0600))
			loaded, err := config.LoadConfig(path)
			require.NoError(t, err)
			cfg := &loaded.Backend
			cfg.Endpoint = server.URL
			cfg.UseSSL = true
			cfg.UsePathStyle = true
			cfg.TLS = config.BackendTLSConfig{CAFile: ca}
			cfg.Retry = config.BackendRetryConfig{Mode: "off"}
			client, err := NewClientFactory(cfg).GetClient()
			require.NoError(t, err)
			length := int64(7)
			_, err = client.PutObject(t.Context(), "bucket", "key", bytes.NewReader([]byte("payload")), nil, &length, "", nil, "", "", "", "", "")
			require.NoError(t, err)
			put := <-observed
			require.Equal(t, tc.want, put.protocol)
			require.Equal(t, "payload", put.body)
			require.Contains(t, put.query, "x-id=PutObject")
			_, err = client.UploadPart(t.Context(), "bucket", "key", "upload", 1, bytes.NewReader([]byte("payload")), &length)
			require.NoError(t, err)
			part := <-observed
			require.Equal(t, tc.want, part.protocol)
			require.Equal(t, "payload", part.body)
			require.Contains(t, part.query, "uploadId=upload")
			proxy, err := NewProxyClient(cfg)
			require.NoError(t, err)
			request := httptest.NewRequest(http.MethodPut, "/bucket/key", nil)
			response, err := proxy.ForwardRequest(t.Context(), request, http.MethodPut, "bucket", "key", bytes.NewReader([]byte("payload")))
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
			forward := <-observed
			require.Equal(t, tc.want, forward.protocol)
			require.Equal(t, "payload", forward.body)
		})
	}
}

func TestGH462ForcedHTTP1StillVerifiesTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(server.Close)
	transport, err := NewBackendHTTPTransport(config.BackendTLSConfig{}, true)
	require.NoError(t, err)
	t.Cleanup(transport.CloseIdleConnections)
	_, err = (&http.Client{Transport: transport}).Get(server.URL)
	require.Error(t, err)
}

func TestGH462PlainHTTPRemainsHTTP1(t *testing.T) {
	protocol := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		protocol <- r.Proto
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	for _, force := range []bool{false, true} {
		transport, err := NewBackendHTTPTransport(config.BackendTLSConfig{}, force)
		require.NoError(t, err)
		response, err := (&http.Client{Transport: transport}).Get(server.URL)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())
		require.Equal(t, "HTTP/1.1", <-protocol)
		transport.CloseIdleConnections()
	}
}
