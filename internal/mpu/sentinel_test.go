package mpu

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/alicebob/miniredis/v2/server"
	"github.com/cloud37/s3-encryption-gateway/internal/config"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sentinelTestMaster = "gateway-state"

// fakeSentinel implements the Sentinel commands that the client sends.
type fakeSentinel struct {
	primary  atomic.Value // host:port
	noQuorum atomic.Bool
	lookups  atomic.Int32
}

func (f *fakeSentinel) serve(t *testing.T, mr *miniredis.Miniredis) {
	t.Helper()
	require.NoError(t, mr.Server().Register("SENTINEL", func(c *server.Peer, _ string, args []string) {
		if len(args) != 2 || args[1] != sentinelTestMaster {
			c.WriteError("ERR No such master with that name")
			return
		}
		switch strings.ToLower(args[0]) {
		case "ckquorum":
			if f.noQuorum.Load() {
				c.WriteError("NOQUORUM 1 usable Sentinels")
				return
			}
			c.WriteInline("OK 3 usable Sentinels")
		case "get-master-addr-by-name":
			f.lookups.Add(1)
			host, port, _ := net.SplitHostPort(f.primary.Load().(string))
			c.WriteStrings([]string{host, port})
		}
	}))
}

func sentinelTestConfig(sentinelAddrs ...string) config.ValkeyConfig {
	return config.ValkeyConfig{
		Sentinel:     config.ValkeySentinelConfig{MasterName: sentinelTestMaster, Addrs: sentinelAddrs},
		EncryptState: config.BoolPtr(false),
		TTLSeconds:   60,
		DialTimeout:  time.Second,
		ReadTimeout:  time.Second,
		WriteTimeout: time.Second,
		PoolSize:     2,
	}
}

func TestNewValkeyStateStore_SentinelFollowsPrimary(t *testing.T) {
	for _, tc := range []struct {
		name  string
		after func(formerPrimary *miniredis.Miniredis)
	}{
		{"former primary stops", (*miniredis.Miniredis).Close},
		{"former primary stays reachable", func(*miniredis.Miniredis) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			first, second, sentinel := miniredis.RunT(t), miniredis.RunT(t), miniredis.RunT(t)
			var fake fakeSentinel
			fake.primary.Store(first.Addr())
			fake.serve(t, sentinel)

			cfg := sentinelTestConfig(sentinel.Addr())
			cfg.InsecureAllowPlaintext = true
			store, err := NewValkeyStateStore(ctx, cfg, nil, "")
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			require.NoError(t, store.Client().Set(ctx, "written-to", "first", 0).Err())
			first.CheckGet(t, "written-to", "first")

			fake.primary.Store(second.Addr())
			tc.after(first)
			require.Eventually(t, func() bool {
				_ = store.Client().Set(ctx, "written-to", "second", 0).Err()
				got, err := second.Get("written-to")
				return err == nil && got == "second"
			}, 3*sentinelConnMaxLifetime, 50*time.Millisecond)
		})
	}
}

func TestFailoverClient_PrimaryAddr(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0") // accepts connections and never replies
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })
	serve := func(primary string, noQuorum bool) string {
		var fake fakeSentinel
		fake.primary.Store(primary)
		fake.noQuorum.Store(noQuorum)
		server := miniredis.RunT(t)
		fake.serve(t, server)
		return server.Addr()
	}
	a, b := serve("present:6379", false), serve("present:6379", false)
	outdated, noQuorum := serve("former:6379", false), serve("former:6379", true)

	for _, tc := range []struct {
		name    string
		addrs   []string
		primary string
		wantErr string
	}{
		{"majority with an outdated Sentinel", []string{outdated, a, b}, "present:6379", ""},
		{"majority with a silent Sentinel", []string{silent.Addr().String(), a, b}, "present:6379", ""},
		{"no majority", []string{outdated, a}, "", "(reported: map[former:6379:1 present:6379:1])"},
		{"no quorum", []string{noQuorum}, "", "NOQUORUM"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newFailoverClient(sentinelTestConfig(tc.addrs...).Sentinel, redis.UniversalOptions{ReadTimeout: time.Minute})
			t.Cleanup(func() { _ = client.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for range 20 { // the reply order varies
				addr, err := client.primaryAddr(ctx)
				require.Equal(t, tc.primary, addr)
				if tc.wantErr != "" {
					require.ErrorContains(t, err, tc.wantErr)
				} else {
					require.NoError(t, err)
				}
			}
		})
	}
}

// Without a limit, go-redis dials 20 times for one command. When the host of the
// primary does not respond, each dial takes the full timeout.
func TestFailoverClient_LimitsDialsPerCommand(t *testing.T) {
	primary, sentinel := miniredis.RunT(t), miniredis.RunT(t)
	var fake fakeSentinel
	fake.primary.Store(primary.Addr())
	fake.serve(t, sentinel)
	primary.Close()

	client := newFailoverClient(sentinelTestConfig(sentinel.Addr()).Sentinel, redis.UniversalOptions{})
	t.Cleanup(func() { _ = client.Close() })
	require.Error(t, client.Ping(context.Background()).Err())
	require.Equal(t, int32(4), fake.lookups.Load()) // one command and three retries
}

// TestNewValkeyStateStore_SentinelAuthAndTLS uses other credentials for the
// Sentinel than for the primary and one certificate, valid for 127.0.0.1, on both.
func TestNewValkeyStateStore_SentinelAuthAndTLS(t *testing.T) {
	https := httptest.NewTLSServer(nil)
	t.Cleanup(https.Close)
	serverTLS := &tls.Config{Certificates: https.TLS.Certificates}
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: https.Certificate().Raw}), 0o600))

	data, err := miniredis.RunTLS(serverTLS)
	require.NoError(t, err)
	t.Cleanup(data.Close)
	data.RequireUserAuth("gateway", "data-password")
	sentinel, err := miniredis.RunTLS(serverTLS)
	require.NoError(t, err)
	t.Cleanup(sentinel.Close)
	sentinel.RequireUserAuth("observer", "sentinel-password")
	var fake fakeSentinel
	fake.serve(t, sentinel)

	t.Setenv("TEST_DATA_PASSWORD", "data-password")
	t.Setenv("TEST_SENTINEL_PASSWORD", "sentinel-password")

	for _, tc := range []struct {
		name             string
		primary          string
		sentinelPassword string
		wantErr          string
	}{
		{"separate credentials", data.Addr(), "TEST_SENTINEL_PASSWORD", ""},
		{"data credentials are not sent to the Sentinel", data.Addr(), "", ""}, // it would reject them
		{"primary certificate must match the reported address", net.JoinHostPort("localhost", data.Port()), "TEST_SENTINEL_PASSWORD", "not localhost"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake.primary.Store(tc.primary)
			cfg := sentinelTestConfig(sentinel.Addr())
			cfg.Username, cfg.PasswordEnv = "gateway", "TEST_DATA_PASSWORD"
			if tc.sentinelPassword != "" {
				cfg.Sentinel.Username, cfg.Sentinel.PasswordEnv = "observer", tc.sentinelPassword
			}
			cfg.TLS = config.ValkeyTLSConfig{Enabled: true, CAFile: caFile}
			store, err := NewValkeyStateStore(context.Background(), cfg, nil, "")
			if tc.wantErr != "" {
				require.ErrorIs(t, err, ErrStateUnavailable)
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.NoError(t, store.Close())
		})
	}
}
