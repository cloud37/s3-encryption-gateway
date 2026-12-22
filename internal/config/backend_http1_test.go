package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGH462HTTP1Config(t *testing.T) {
	t.Setenv("BACKEND_ACCESS_KEY", "key")
	t.Setenv("BACKEND_SECRET_KEY", "secret")
	t.Setenv("ENCRYPTION_PASSWORD", "password")
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("auth:\n  credentials:\n    - access_key: gateway\n      secret_key: secret\nbackend:\n  force_http1: false\n"), 0600))
	old, present := os.LookupEnv("BACKEND_FORCE_HTTP1")
	require.NoError(t, os.Unsetenv("BACKEND_FORCE_HTTP1"))
	t.Cleanup(func() {
		if present {
			_ = os.Setenv("BACKEND_FORCE_HTTP1", old)
		} else {
			_ = os.Unsetenv("BACKEND_FORCE_HTTP1")
		}
	})
	cfg, err := LoadConfig(path)
	require.NoError(t, err)
	require.False(t, cfg.Backend.ForceHTTP1)
	withoutOption := filepath.Join(t.TempDir(), "default.yaml")
	require.NoError(t, os.WriteFile(withoutOption, []byte("auth:\n  credentials:\n    - access_key: gateway\n      secret_key: secret\n"), 0600))
	defaults, err := LoadConfig(withoutOption)
	require.NoError(t, err)
	require.True(t, defaults.Backend.ForceHTTP1)
	withHTTP1 := filepath.Join(t.TempDir(), "http1.yaml")
	require.NoError(t, os.WriteFile(withHTTP1, []byte("auth:\n  credentials:\n    - access_key: gateway\n      secret_key: secret\nbackend:\n  force_http1: true\n"), 0600))
	trueConfig, err := LoadConfig(withHTTP1)
	require.NoError(t, err)
	require.True(t, trueConfig.Backend.ForceHTTP1)
	t.Setenv("BACKEND_FORCE_HTTP1", "true")
	cfg, err = LoadConfig(path)
	require.NoError(t, err)
	require.True(t, cfg.Backend.ForceHTTP1)
	t.Setenv("BACKEND_FORCE_HTTP1", "false")
	cfg, err = LoadConfig(withoutOption)
	require.NoError(t, err)
	require.False(t, cfg.Backend.ForceHTTP1)
	cfg, err = LoadConfig(withHTTP1)
	require.NoError(t, err)
	require.False(t, cfg.Backend.ForceHTTP1)
	for _, value := range []string{"invalid", ""} {
		t.Setenv("BACKEND_FORCE_HTTP1", value)
		_, err = LoadConfig(path)
		require.ErrorContains(t, err, "BACKEND_FORCE_HTTP1")
	}
}
