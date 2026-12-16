package config

import (
	"testing"
	"time"
)

// These cases pin the exact accept/reject boundary of BackendRetryConfig.Validate
// and the credential wire formats. Each was chosen from the surviving mutants of
// the nightly Gremlins run (#472): flipping a comparison or an AND/OR at these
// sites used to leave the package tests green.

func validRetry() *BackendRetryConfig {
	r := BackendRetryConfig{}
	r.Normalize()
	return &r
}

func TestBackendRetryValidate_Boundaries(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*BackendRetryConfig)
		wantErr bool
	}{
		{"defaults are valid", func(r *BackendRetryConfig) {}, false},
		{"max_attempts at lower bound", func(r *BackendRetryConfig) { r.MaxAttempts = 1 }, false},
		{"max_attempts below lower bound", func(r *BackendRetryConfig) { r.MaxAttempts = 0 }, true},
		{"max_attempts at upper bound", func(r *BackendRetryConfig) { r.MaxAttempts = 10 }, false},
		{"max_attempts above upper bound", func(r *BackendRetryConfig) { r.MaxAttempts = 11 }, true},
		{"initial_backoff at 1ms", func(r *BackendRetryConfig) { r.InitialBackoff = time.Millisecond }, false},
		{"initial_backoff below 1ms", func(r *BackendRetryConfig) { r.InitialBackoff = time.Millisecond - time.Nanosecond }, true},
		{"max_backoff equal to initial", func(r *BackendRetryConfig) {
			r.InitialBackoff = 10 * time.Millisecond
			r.MaxBackoff = 10 * time.Millisecond
		}, false},
		{"max_backoff below initial", func(r *BackendRetryConfig) {
			r.InitialBackoff = 10 * time.Millisecond
			r.MaxBackoff = 9 * time.Millisecond
		}, true},
		{"max_backoff at 5m", func(r *BackendRetryConfig) { r.MaxBackoff = 5 * time.Minute }, false},
		{"max_backoff above 5m", func(r *BackendRetryConfig) { r.MaxBackoff = 5*time.Minute + time.Nanosecond }, true},
		{"unknown mode", func(r *BackendRetryConfig) { r.Mode = "sometimes" }, true},
		{"unknown jitter", func(r *BackendRetryConfig) { r.Jitter = "sticky" }, true},
		{"per_operation at 1", func(r *BackendRetryConfig) { r.PerOperation = map[string]int{"GetObject": 1} }, false},
		{"per_operation at 0", func(r *BackendRetryConfig) { r.PerOperation = map[string]int{"GetObject": 0} }, true},
		{"per_operation at 10", func(r *BackendRetryConfig) { r.PerOperation = map[string]int{"GetObject": 10} }, false},
		{"per_operation at 11", func(r *BackendRetryConfig) { r.PerOperation = map[string]int{"GetObject": 11} }, true},
		{"per_operation unknown name", func(r *BackendRetryConfig) { r.PerOperation = map[string]int{"GetObjct": 3} }, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := validRetry()
			tc.mutate(r)
			err := r.Validate()
			if tc.wantErr && err == nil {
				t.Fatalf("Validate() = nil, want an error for %+v", *r)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Validate() = %v, want nil for %+v", err, *r)
			}
		})
	}
}

func TestParseSessionDeadline_StrictGMT(t *testing.T) {
	ok := []string{"2026-01-02T03:04:05Z", "2026-01-02T03:04:05.123456789Z"}
	for _, v := range ok {
		if _, err := parseSessionDeadline(v); err != nil {
			t.Fatalf("parseSessionDeadline(%q) = %v, want nil", v, err)
		}
	}

	bad := []string{
		"",
		"2026-01-02T03:04:05+01:00",    // offset instead of Z
		"2026-01-02T03:04:05z",         // lower-case z is not the wire contract
		"2026-01-02T03:04:05.123,456Z", // RFC3339 allows a comma; the contract does not
		"2026-01-02 03:04:05Z",         // space instead of T
		"0001-01-01T00:00:00Z",         // zero time
	}
	for _, v := range bad {
		if _, err := parseSessionDeadline(v); err == nil {
			t.Fatalf("parseSessionDeadline(%q) = nil error, want an error", v)
		}
	}
}

func TestValidateGatewayCredentials_SessionTokenBounds(t *testing.T) {
	expires := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	gmt := expires

	cred := func(token string, at *time.Time) GatewayCredential {
		return GatewayCredential{AccessKey: "AK", SecretKey: "SK", SessionToken: token, ExpiresAt: at}
	}

	if err := ValidateGatewayCredentials([]GatewayCredential{cred("tok", &gmt)}, true); err != nil {
		t.Fatalf("GMT session credential rejected: %v", err)
	}
	if err := ValidateGatewayCredentials([]GatewayCredential{cred("tok", nil)}, true); err == nil {
		t.Fatal("session credential without expires_at was accepted")
	}
	zero := time.Time{}
	if err := ValidateGatewayCredentials([]GatewayCredential{cred("tok", &zero)}, true); err == nil {
		t.Fatal("session credential with zero expires_at was accepted")
	}
	offset := expires.In(time.FixedZone("CET", 3600))
	if err := ValidateGatewayCredentials([]GatewayCredential{cred("tok", &offset)}, true); err == nil {
		t.Fatal("session credential with a non-GMT expires_at was accepted")
	}
	if err := ValidateGatewayCredentials([]GatewayCredential{cred("tok\ninject", &gmt)}, true); err == nil {
		t.Fatal("session token with a newline was accepted")
	}
	// A static credential must not carry a deadline.
	static := GatewayCredential{AccessKey: "AK2", SecretKey: "SK2", ExpiresAt: &gmt}
	if err := ValidateGatewayCredentials([]GatewayCredential{static}, true); err == nil {
		t.Fatal("static credential with expires_at was accepted")
	}
}
