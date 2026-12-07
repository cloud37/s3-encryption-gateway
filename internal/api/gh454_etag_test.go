package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cloud37/s3-encryption-gateway/internal/crypto"
	"github.com/cloud37/s3-encryption-gateway/internal/mpu"
	"github.com/stretchr/testify/require"
)

func TestGH454ProtectedPartETag(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	etag := `"900150983cd24fb0d6963f7d28e17f72"`
	sealed, err := sealPartETag(key, "upload", 2, etag)
	require.NoError(t, err)
	require.NotContains(t, sealed, etag)
	got, err := openPartETag(key, "upload", 2, sealed)
	require.NoError(t, err)
	require.Equal(t, etag, got)
	other, err := sealPartETag(key, "upload", 2, etag)
	require.NoError(t, err)
	require.NotEqual(t, sealed, other)
	for _, tc := range []struct {
		key    []byte
		id     string
		pn     int32
		sealed string
	}{
		{bytes.Repeat([]byte{8}, 32), "upload", 2, sealed},
		{key, "other", 2, sealed}, {key, "upload", 3, sealed},
		{key, "upload", 2, "invalid"},
	} {
		_, err := openPartETag(tc.key, tc.id, tc.pn, tc.sealed)
		require.Error(t, err)
	}
}

func TestGH454MultipartProtectedStateLegacyAndTamper(t *testing.T) {
	if newUploadETagHash() == nil {
		t.Skip("non-FIPS compatibility path")
	}
	h, base, mr := newMPUTestHandler(t, "gh454-*")
	c := &sec38CountingClient{mpuMockS3Client: base}
	h.s3Client = c
	id, router := sec38CreateUpload(t, h, "gh454-bucket", "object")
	data := []byte("abc")
	first := sec38UploadPart(t, router, "gh454-bucket", "object", id, 1, data)
	requireStatus(t, first, http.StatusOK)
	clientETag := quoteETag(expectedOriginalETagForBuild(data))
	require.Equal(t, clientETag, first.Header().Get("ETag"))
	state, err := h.mpuStateStore.Get(context.Background(), id)
	require.NoError(t, err)
	require.Len(t, state.Parts, 1)
	pr := state.Parts[0]
	require.NotEmpty(t, pr.ClientETagSealed)
	require.NotEqual(t, clientETag, pr.ETag)
	var redisKey string
	for _, k := range mr.Keys() {
		if strings.HasPrefix(k, "mpu:") && mr.HGet(k, "part:1") != "" {
			redisKey = k
		}
	}
	require.NotEmpty(t, redisKey)
	raw := mr.HGet(redisKey, "part:1")
	require.NotContains(t, raw, strings.Trim(clientETag, `"`))
	list := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest("GET", "/gh454-bucket/object?uploadId="+id, nil))
		return w
	}
	w := list()
	requireStatus(t, w, http.StatusOK)
	require.Equal(t, clientETag, gh454ListedETag(t, w))
	retry := sec38UploadPart(t, router, "gh454-bucket", "object", id, 1, data)
	requireStatus(t, retry, http.StatusOK)
	require.Equal(t, clientETag, retry.Header().Get("ETag"))
	require.Equal(t, 1, c.uploadPartCalls)
	wrong := httptest.NewRecorder()
	body := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, pr.ETag)
	router.ServeHTTP(wrong, httptest.NewRequest("POST", "/gh454-bucket/object?uploadId="+id, strings.NewReader(body)))
	require.Equal(t, http.StatusBadRequest, wrong.Code)
	require.Equal(t, 0, c.completeCalls)
	state, err = h.mpuStateStore.Get(context.Background(), id)
	require.NoError(t, err)
	require.Equal(t, mpu.UploadPhaseOpen, state.Phase)
	var obj map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(raw), &obj))
	obj["client_etag_sealed"] = "corrupted"
	tampered, err := json.Marshal(obj)
	require.NoError(t, err)
	mr.HSet(redisKey, "part:1", string(tampered))
	require.Equal(t, http.StatusInternalServerError, list().Code)
	require.Equal(t, http.StatusInternalServerError, sec38UploadPart(t, router, "gh454-bucket", "object", id, 1, data).Code)
	body = fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, clientETag)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest("POST", "/gh454-bucket/object?uploadId="+id, strings.NewReader(body)))
	require.NotEqual(t, http.StatusOK, w.Code)
	require.Equal(t, 0, c.completeCalls)
	// A part written before this change has no protected client ETag and retains
	// its original backend ETag across retry, listing and completion.
	delete(obj, "client_etag_sealed")
	legacy, err := json.Marshal(obj)
	require.NoError(t, err)
	mr.HSet(redisKey, "part:1", string(legacy))
	retry = sec38UploadPart(t, router, "gh454-bucket", "object", id, 1, data)
	require.Equal(t, pr.ETag, retry.Header().Get("ETag"))
	require.Equal(t, pr.ETag, gh454ListedETag(t, list()))
	body = fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, pr.ETag)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest("POST", "/gh454-bucket/object?uploadId="+id, strings.NewReader(body)))
	requireStatus(t, w, http.StatusOK)
	require.Equal(t, pr.ETag, c.completeParts[0].ETag)
}

func TestGH454CopyPartUsesClientETagAndBackendCompletion(t *testing.T) {
	h, base, _ := newMPUTestHandler(t, "gh454copy-*")
	c := &sec38CountingClient{mpuMockS3Client: base}
	h.s3Client = c
	base.objects["source/plain"], base.metadata["source/plain"] = []byte("copy-data"), map[string]string{}
	id, router := sec38CreateUpload(t, h, "gh454copy-bucket", "dest")
	copyPart := func() string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("PUT", "/gh454copy-bucket/dest?partNumber=1&uploadId="+id, nil)
		r.Header.Set("x-amz-copy-source", "/source/plain")
		router.ServeHTTP(w, r)
		requireStatus(t, w, http.StatusOK)
		var response struct {
			ETag string `xml:"ETag"`
		}
		require.NoError(t, xml.Unmarshal(w.Body.Bytes(), &response))
		return response.ETag
	}
	etag := copyPart()
	if newUploadETagHash() != nil {
		require.Equal(t, quoteETag(expectedOriginalETagForBuild([]byte("copy-data"))), etag)
	}
	require.Equal(t, etag, copyPart())
	require.Equal(t, 1, c.uploadPartCalls)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest("GET", "/gh454copy-bucket/dest?uploadId="+id, nil))
	requireStatus(t, w, http.StatusOK)
	require.Equal(t, etag, gh454ListedETag(t, w))
	body := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, etag)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest("POST", "/gh454copy-bucket/dest?uploadId="+id, strings.NewReader(body)))
	requireStatus(t, w, http.StatusOK)
	require.Equal(t, `"00000000000000000000000000000001"`, c.completeParts[0].ETag)
}

func TestGH454UploadETagReaderAndStreamingPUT(t *testing.T) {
	if newUploadETagHash() == nil {
		t.Skip("non-FIPS compatibility path")
	}
	reader := &uploadETagReader{r: bytes.NewReader([]byte("abc")), h: newUploadETagHash()}
	require.Empty(t, reader.etag(3, true))
	_, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.Equal(t, `"900150983cd24fb0d6963f7d28e17f72"`, reader.etag(0, false))
	engine, err := newAPIUnitChunkedEngine([]byte("gh454-streaming-password"), "AES256-GCM", []string{"AES256-GCM"}, true, crypto.MinChunkSize)
	require.NoError(t, err)
	backend := &gh353AdvancedPutClient{mockS3Client: newMockS3Client(), responseETag: `"backend"`}
	h := NewHandler(backend, engine, nil, getTestMetrics())
	data := []byte("streaming PUT test")
	in := gh353TestInput("PutObject", bytes.NewReader(data), int64(len(data)))
	result, err := h.putObjectData(context.Background(), backend, in)
	require.NoError(t, err)
	require.Equal(t, quoteETag(expectedOriginalETagForBuild(data)), result.ClientETag)
	require.Empty(t, backend.mockS3Client.metadata["bucket/key"][crypto.MetaOriginalETag])

	// Passthrough bodies that already support seeking must remain seekable for
	// backend retries rather than being wrapped in a one-way digest reader.
	for _, plainEngine := range []crypto.EncryptionEngine{crypto.PassthroughEngine{}, &crypto.PassthroughEngine{}} {
		client := &gh353RetryAdvancedClient{mockS3Client: newMockS3Client(), failFirst: true}
		plainHandler := NewHandler(client, plainEngine, nil, getTestMetrics())
		in := gh353TestInput("PutObject", bytes.NewReader(data), int64(len(data)))
		result, err := plainHandler.putObjectData(context.Background(), client, in)
		require.NoError(t, err)
		require.Equal(t, result.Backend.ETag, result.ClientETag)
		require.Equal(t, data, client.first)
		require.Equal(t, data, client.second)
	}
}

func TestGH454FIPSPartTagsRemainOpaque(t *testing.T) {
	if newUploadETagHash() != nil {
		t.Skip("FIPS compatibility policy")
	}
	h, _, _ := newMPUTestHandler(t, "gh454fips-*")
	id, router := sec38CreateUpload(t, h, "gh454fips-bucket", "object")
	w := sec38UploadPart(t, router, "gh454fips-bucket", "object", id, 1, []byte("abc"))
	requireStatus(t, w, http.StatusOK)
	state, err := h.mpuStateStore.Get(context.Background(), id)
	require.NoError(t, err)
	require.Len(t, state.Parts, 1)
	require.Equal(t, mpu.PartStatusCommitted, state.Parts[0].Status)
	require.Empty(t, state.Parts[0].ClientETagSealed)
	require.Equal(t, state.Parts[0].ETag, w.Header().Get("ETag"))
}

func gh454ListedETag(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var response struct {
		Parts []struct {
			ETag string `xml:"ETag"`
		} `xml:"Part"`
	}
	require.NoError(t, xml.Unmarshal(w.Body.Bytes(), &response))
	require.Len(t, response.Parts, 1)
	return response.Parts[0].ETag
}
