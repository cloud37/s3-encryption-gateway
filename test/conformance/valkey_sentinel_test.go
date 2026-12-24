//go:build conformance

package conformance

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/cloud37/s3-encryption-gateway/internal/config"
	"github.com/cloud37/s3-encryption-gateway/internal/mpu"
	"github.com/cloud37/s3-encryption-gateway/test/harness"
	"github.com/cloud37/s3-encryption-gateway/test/provider"
	"github.com/redis/go-redis/v9"
)

// testMPUValkeySentinelFailover kills the Valkey primary in the middle of an
// encrypted multipart upload and completes the upload on the promoted replica.
func testMPUValkeySentinelFailover(t *testing.T, inst provider.Instance) {
	t.Helper()
	ctx := context.Background()
	valkey := provider.StartValkeySentinel(ctx, t)
	store, err := mpu.NewValkeyStateStore(ctx, config.ValkeyConfig{
		Sentinel:     config.ValkeySentinelConfig{MasterName: valkey.MasterName, Addrs: valkey.SentinelAddrs},
		EncryptState: config.BoolPtr(false), InsecureAllowPlaintext: true, StateV2Writer: true, TTLSeconds: 3600,
		DialTimeout: 2 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: time.Second, PoolSize: 4,
	}, nil, "")
	if err != nil {
		t.Fatalf("create MPU state store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	gw := harness.StartGateway(t, inst, harness.WithMPUStateStore(store), harness.WithEncryptedMPUForBucket(inst.Bucket))

	key := uniqueKey(t)
	first := bytes.Repeat([]byte("before failover "), 5*1024*1024/16)
	second := []byte("after failover")
	uploadID := initiateMultipartUpload(t, gw, inst.Bucket, key)
	firstETag := uploadPart(t, gw, inst.Bucket, key, uploadID, 1, first)

	// Replication is asynchronous. The replica acknowledges the marker only
	// after everything that was written before it.
	var acknowledged *redis.Cmd
	if _, err := store.Client().Pipelined(ctx, func(p redis.Pipeliner) error {
		p.Set(ctx, "replication-marker", "", time.Minute)
		acknowledged = p.Do(ctx, "WAIT", 1, 5000)
		return nil
	}); err != nil || acknowledged.Val() != int64(1) {
		t.Fatalf("wait for the replica: acknowledged=%v err=%v", acknowledged.Val(), err)
	}

	if err := valkey.KillPrimary(ctx); err != nil {
		t.Fatalf("kill Valkey primary: %v", err)
	}
	killed := time.Now()
	var secondETag string
	for {
		status, body, etag := uploadPartNegative(t, gw, inst.Bucket, key, uploadID, 2, second)
		if status == http.StatusOK {
			secondETag = etag
			break
		}
		if status != http.StatusServiceUnavailable {
			t.Fatalf("UploadPart during the failover: status %d, expected 503: %s", status, body)
		}
		if time.Since(killed) > time.Minute {
			t.Fatalf("UploadPart still refused %s after the primary was killed", time.Since(killed))
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("UploadPart accepted %s after the primary was killed", time.Since(killed).Round(time.Millisecond))

	completeMultipartUpload(t, gw, inst.Bucket, key, uploadID, []mpuPart{{1, firstETag}, {2, secondETag}})
	if got := get(t, gw, inst.Bucket, key); !bytes.Equal(got, append(first, second...)) {
		t.Fatalf("object after the failover differs: got %d bytes, expected %d", len(got), len(first)+len(second))
	}
}
