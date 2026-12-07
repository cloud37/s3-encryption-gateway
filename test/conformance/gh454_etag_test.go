//go:build conformance

package conformance

import (
	"bytes"
	"context"
	"crypto/md5" // s3cmd compares S3 upload response ETags to plaintext MD5.
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/cloud37/s3-encryption-gateway/internal/config"
	"github.com/cloud37/s3-encryption-gateway/test/harness"
	"github.com/cloud37/s3-encryption-gateway/test/provider"
)

func gh454PlaintextETag(data []byte) string {
	sum := md5.Sum(data)
	return fmt.Sprintf("\"%x\"", sum)
}

// Bucket-policy engines use the configuration flag when selecting envelope mode.
func gh454EnableKeyManager(cfg *config.Config) { cfg.Encryption.KeyManager.Enabled = true }

func testGH454SinglePutETag(t *testing.T, inst provider.Instance) {
	t.Helper()
	gw := harness.StartGateway(t, inst, harness.WithKeyManager(makeAESKEKManager(t)), harness.WithConfigMutator(gh454EnableKeyManager))
	key := uniqueKey(t)
	t.Cleanup(func() { cleanupPostObject(t, inst, key) })
	data := bytes.Repeat([]byte("GH454 single PUT"), 1024)
	req, err := http.NewRequest(http.MethodPut, objectURL(gw, inst.Bucket, key), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := gw.HTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT: status=%d body=%s read error=%v", resp.StatusCode, body, err)
	}
	if etag, want := resp.Header.Get("ETag"), gh454PlaintextETag(data); !gh454FIPS && etag != want {
		t.Errorf("PUT ETag = %q, s3cmd expects plaintext MD5 %q", etag, want)
	} else if gh454FIPS && (etag == "" || etag == want) {
		t.Errorf("FIPS PUT ETag = %q, expected opaque backend ETag", etag)
	}
	if got := get(t, gw, inst.Bucket, key); !bytes.Equal(got, data) {
		t.Error("successful PUT did not round-trip plaintext")
	}
}

func testGH454EncryptedPartETag(t *testing.T, inst provider.Instance) {
	t.Helper()
	vk := provider.StartValkey(context.Background(), t)
	gw := harness.StartGateway(t, inst, harness.WithKeyManager(makeAESKEKManager(t)),
		harness.WithValkeyAddr(vk.Addr), harness.WithEncryptedMPUForBucket(inst.Bucket), harness.WithConfigMutator(gh454EnableKeyManager))
	key := uniqueKey(t)
	t.Cleanup(func() { cleanupPostObject(t, inst, key) })
	uploadID := initiateMultipartUpload(t, gw, inst.Bucket, key)
	completed := false
	t.Cleanup(func() {
		if !completed {
			abortMultipartUpload(t, gw, inst.Bucket, key, uploadID)
		}
	})
	part1 := bytes.Repeat([]byte("a"), 5*1024*1024)
	part2 := []byte("GH454 final part")
	etag1 := uploadPart(t, gw, inst.Bucket, key, uploadID, 1, part1)
	if want := gh454PlaintextETag(part1); !gh454FIPS && etag1 != want {
		t.Errorf("UploadPart 1 ETag = %q, s3cmd expects plaintext MD5 %q", etag1, want)
	} else if gh454FIPS && (etag1 == "" || etag1 == want) {
		t.Errorf("FIPS UploadPart 1 ETag = %q, expected opaque backend ETag", etag1)
	}
	if retry := uploadPart(t, gw, inst.Bucket, key, uploadID, 1, part1); retry != etag1 {
		t.Errorf("identical retry ETag = %q, want %q", retry, etag1)
	}
	changed := bytes.Repeat([]byte("b"), len(part1))
	if status, body := uploadPartStatus(t, gw, inst.Bucket, key, uploadID, 1, changed); status != http.StatusConflict || !strings.Contains(body, "OperationAborted") {
		t.Errorf("changed retry: status=%d body=%s, want 409 OperationAborted", status, body)
	}
	etag2 := uploadPart(t, gw, inst.Bucket, key, uploadID, 2, part2)
	if want := gh454PlaintextETag(part2); !gh454FIPS && etag2 != want {
		t.Errorf("UploadPart 2 ETag = %q, s3cmd expects plaintext MD5 %q", etag2, want)
	} else if gh454FIPS && (etag2 == "" || etag2 == want) {
		t.Errorf("FIPS UploadPart 2 ETag = %q, expected opaque backend ETag", etag2)
	}

	u := fmt.Sprintf("%s/%s/%s?uploadId=%s", gw.URL, inst.Bucket, key, uploadID)
	resp, err := gw.HTTPClient().Get(u)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("ListParts: status=%d body=%s read error=%v", resp.StatusCode, body, err)
	}
	var listed struct {
		Parts []struct {
			Number int    `xml:"PartNumber"`
			ETag   string `xml:"ETag"`
		} `xml:"Part"`
	}
	if err := xml.Unmarshal(body, &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Parts) != 2 || listed.Parts[0].Number != 1 || listed.Parts[0].ETag != etag1 || listed.Parts[1].Number != 2 || listed.Parts[1].ETag != etag2 {
		t.Errorf("ListParts = %+v, want returned part ETags %q and %q", listed.Parts, etag1, etag2)
	}
	status, failure, _ := completeMultipartUploadNegative(t, gw, inst.Bucket, key, uploadID, []mpuPart{{1, `"00000000000000000000000000000000"`}, {2, etag2}})
	if status != http.StatusBadRequest || !strings.Contains(failure, "InvalidPart") {
		t.Fatalf("completion with incorrect ETag: status=%d body=%s, want 400 InvalidPart", status, failure)
	}
	status, result, _ := completeMultipartUploadNegative(t, gw, inst.Bucket, key, uploadID, []mpuPart{{1, etag1}, {2, etag2}})
	var completion struct {
		XMLName xml.Name
	}
	if err := xml.Unmarshal([]byte(result), &completion); err != nil || status != http.StatusOK || completion.XMLName.Local != "CompleteMultipartUploadResult" {
		t.Fatalf("completion: status=%d body=%s decode error=%v", status, result, err)
	}
	completed = true
	want := append(part1, part2...)
	if got := get(t, gw, inst.Bucket, key); !bytes.Equal(got, want) {
		t.Error("completed MPU did not round-trip plaintext")
	}
}

// s3cmd's upload response check is independent of --no-check-md5, which
// controls sync comparison. Exercise the actual client, not just its algorithm.
type gh454S3cmdRunner struct{ multipart bool }

func (r *gh454S3cmdRunner) Name() string  { return "s3cmd-2.4.0" }
func (r *gh454S3cmdRunner) Image() string { return pythonImage }
func (r *gh454S3cmdRunner) Script(_ sdkTestEnv) string {
	size := "1"
	extra := "--disable-multipart"
	if r.multipart {
		size = "6"
		extra = "--multipart-chunk-size-mb=5"
	}
	return `set -e
pip install -q s3cmd==2.4.0
dd if=/dev/zero of=/tmp/gh454.bin bs=1M count=` + size + ` 2>/dev/null
host=${GATEWAY_ENDPOINT#http://}
set +e
s3cmd --access_key="$AWS_ACCESS_KEY_ID" --secret_key="$AWS_SECRET_ACCESS_KEY" --host="$host" --host-bucket="$host" --no-ssl --no-progress --max-retries=1 ` + extra + ` put /tmp/gh454.bin "s3://$GATEWAY_BUCKET/$GATEWAY_KEY"
result=$?
set -e
echo "s3cmd-put-exit:$result"
exit "$result"
`
}
func (r *gh454S3cmdRunner) AssertOutput(code int, out, _ string) error {
	if code != 0 || !strings.Contains(out, "s3cmd-put-exit:0") {
		return fmt.Errorf("s3cmd upload failed (exit %d)", code)
	}
	return nil
}

func testGH454S3cmdSinglePut(t *testing.T, inst provider.Instance) {
	t.Helper()
	if gh454FIPS {
		t.Skip("s3cmd requires plaintext MD5 ETags, excluded from the FIPS profile")
	}
	gw := harness.StartGateway(t, inst, harness.WithKeyManager(makeAESKEKManager(t)),
		harness.WithAuth(config.GatewayCredential{AccessKey: inst.AccessKey, SecretKey: inst.SecretKey}), harness.WithConfigMutator(gh454EnableKeyManager))
	gh454RunS3cmd(t, inst, gw, false)
}

func testGH454S3cmdEncryptedMPU(t *testing.T, inst provider.Instance) {
	t.Helper()
	if gh454FIPS {
		t.Skip("s3cmd requires plaintext MD5 ETags, excluded from the FIPS profile")
	}
	vk := provider.StartValkey(context.Background(), t)
	gw := harness.StartGateway(t, inst, harness.WithKeyManager(makeAESKEKManager(t)),
		harness.WithValkeyAddr(vk.Addr), harness.WithEncryptedMPUForBucket(inst.Bucket),
		harness.WithAuth(config.GatewayCredential{AccessKey: inst.AccessKey, SecretKey: inst.SecretKey}), harness.WithConfigMutator(gh454EnableKeyManager))
	gh454RunS3cmd(t, inst, gw, true)
}

func testGH454AWSCLIEncryptedMPU(t *testing.T, inst provider.Instance) {
	t.Helper()
	vk := provider.StartValkey(context.Background(), t)
	gw := harness.StartGateway(t, inst, harness.WithKeyManager(makeAESKEKManager(t)),
		harness.WithValkeyAddr(vk.Addr), harness.WithEncryptedMPUForBucket(inst.Bucket),
		harness.WithAuth(config.GatewayCredential{AccessKey: inst.AccessKey, SecretKey: inst.SecretKey}), harness.WithConfigMutator(gh454EnableKeyManager))
	key := compatUniqueKey(t)
	t.Cleanup(func() { cleanupPostObject(t, inst, key) })
	t.Cleanup(func() { cleanupPostObject(t, inst, key+"-mp") })
	gh454CleanupMultipart(t, newCompatS3Client(t, gw, inst), inst.Bucket, key+"-mp")
	env := sdkTestEnv{Endpoint: gw.URL, Region: inst.Region, AccessKey: inst.AccessKey, SecretKey: inst.SecretKey, Bucket: inst.Bucket, Key: key}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := runToolContainer(ctx, t, &awscliUnsignedTrailerRunner{}, env); err != nil {
		t.Errorf("AWS CLI compatibility: %v", err)
	}
}

func gh454RunS3cmd(t *testing.T, inst provider.Instance, gw *harness.Gateway, multipart bool) {
	t.Helper()
	key := compatUniqueKey(t)
	t.Cleanup(func() { cleanupPostObject(t, inst, key) })
	client := newCompatS3Client(t, gw, inst)
	if multipart {
		gh454CleanupMultipart(t, client, inst.Bucket, key)
	}
	env := sdkTestEnv{Endpoint: gw.URL, Region: inst.Region, AccessKey: inst.AccessKey, SecretKey: inst.SecretKey, Bucket: inst.Bucket, Key: key}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	err := runToolContainer(ctx, t, &gh454S3cmdRunner{multipart: multipart}, env)
	if err != nil {
		t.Errorf("s3cmd compatibility: %v", err)
	}
	// Even when s3cmd reports failure, a single PUT may already be stored.
	if !multipart || err == nil {
		size := 1 * 1024 * 1024
		if multipart {
			size = 6 * 1024 * 1024
		}
		object, getErr := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(inst.Bucket), Key: aws.String(key)})
		if getErr != nil {
			t.Fatalf("download s3cmd object: %v", getErr)
		}
		got, readErr := io.ReadAll(object.Body)
		object.Body.Close()
		if readErr != nil || !bytes.Equal(got, make([]byte, size)) {
			t.Error("s3cmd object did not round-trip plaintext")
		}
	}
}

func gh454CleanupMultipart(t *testing.T, client *s3.Client, bucket, key string) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		pages := s3.NewListMultipartUploadsPaginator(client, &s3.ListMultipartUploadsInput{Bucket: aws.String(bucket), Prefix: aws.String(key)})
		for pages.HasMorePages() {
			page, err := pages.NextPage(ctx)
			if err != nil {
				t.Errorf("list test multipart uploads: %v", err)
				return
			}
			for _, upload := range page.Uploads {
				if aws.ToString(upload.Key) == key {
					if _, err := client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: aws.String(bucket), Key: upload.Key, UploadId: upload.UploadId}); err != nil {
						t.Errorf("abort test multipart upload: %v", err)
					}
				}
			}
		}
	})
}
