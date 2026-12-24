package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const valkeySentinelTestConfig = `
multipart_state:
  valkey:
    sentinel:
      master_name: from-file
      addrs: ["sentinel-0:26379", "sentinel-1:26379"]
      username: file-user
      password_env: FILE_PASSWORD
`

func TestLoadConfig_ValkeySentinel(t *testing.T) {
	cfg := loadMinimalConfigForSigV2Test(t, valkeySentinelTestConfig)
	require.Equal(t, ValkeySentinelConfig{
		MasterName:  "from-file",
		Addrs:       []string{"sentinel-0:26379", "sentinel-1:26379"},
		Username:    "file-user",
		PasswordEnv: "FILE_PASSWORD",
	}, cfg.MultipartState.Valkey.Sentinel)

	t.Setenv("VALKEY_SENTINEL_MASTER_NAME", "from-env")
	t.Setenv("VALKEY_SENTINEL_ADDRS", "sentinel-2:26379, [::1]:26379")
	t.Setenv("VALKEY_SENTINEL_USERNAME", "env-user")
	t.Setenv("VALKEY_SENTINEL_PASSWORD_ENV", "ENV_PASSWORD")
	cfg = loadMinimalConfigForSigV2Test(t, valkeySentinelTestConfig)
	require.Equal(t, ValkeySentinelConfig{
		MasterName:  "from-env",
		Addrs:       []string{"sentinel-2:26379", "[::1]:26379"},
		Username:    "env-user",
		PasswordEnv: "ENV_PASSWORD",
	}, cfg.MultipartState.Valkey.Sentinel)
}

func TestValidate_ValkeySentinel(t *testing.T) {
	addrs := []string{"sentinel-0:26379"}
	for _, tc := range []struct {
		name    string
		valkey  ValkeyConfig
		wantErr string
	}{
		{"complete", ValkeyConfig{Sentinel: ValkeySentinelConfig{MasterName: "primary", Addrs: addrs}}, ""},
		{"with addr", ValkeyConfig{Addr: "valkey:6379", Sentinel: ValkeySentinelConfig{MasterName: "primary", Addrs: addrs}}, "mutually exclusive"},
		{"without master name", ValkeyConfig{Sentinel: ValkeySentinelConfig{Addrs: addrs}}, "requires both master_name and addrs"},
		{"without addrs", ValkeyConfig{Sentinel: ValkeySentinelConfig{MasterName: "primary"}}, "requires both master_name and addrs"},
		{"only a username", ValkeyConfig{Addr: "valkey:6379", Sentinel: ValkeySentinelConfig{Username: "observer"}}, "mutually exclusive"},
		{"only a password", ValkeyConfig{Sentinel: ValkeySentinelConfig{PasswordEnv: "SENTINEL_PASSWORD"}}, "requires both master_name and addrs"},
		{"addr without port", ValkeyConfig{Sentinel: ValkeySentinelConfig{MasterName: "primary", Addrs: []string{"sentinel-0"}}}, `"sentinel-0" (must be host:port)`},
		{"addr with empty port", ValkeyConfig{Sentinel: ValkeySentinelConfig{MasterName: "primary", Addrs: []string{"sentinel-0:"}}}, `"sentinel-0:" (must be host:port)`},
		{"addr without host", ValkeyConfig{Sentinel: ValkeySentinelConfig{MasterName: "primary", Addrs: []string{":26379"}}}, `":26379" (must be host:port)`},
		{"TLS version is validated", ValkeyConfig{Sentinel: ValkeySentinelConfig{MasterName: "primary", Addrs: addrs}, TLS: ValkeyTLSConfig{MinVersion: "1.0"}}, "tls.min_version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := minValidConfig()
			cfg.CORS.Mode = "gateway" // requires Valkey
			cfg.MultipartState.Valkey = tc.valkey
			err := cfg.Validate()
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}
