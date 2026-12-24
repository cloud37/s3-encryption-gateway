// Package provider — Valkey fixture.
//
// Unlike MinIO / Garage / RustFS, Valkey is not an S3 backend and therefore
// does not implement the full Provider interface. Instead it exposes a
// StartValkey helper that returns a ValkeyInstance for encrypted-MPU tests
// that need a real Valkey state store.
package provider

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"testing"

	tc "github.com/testcontainers/testcontainers-go"
	tcredis "github.com/testcontainers/testcontainers-go/modules/redis"
	"github.com/testcontainers/testcontainers-go/wait"
)

// renovate: datasource=docker depName=valkey/valkey versioning=docker
const valkeyImage = "valkey/valkey:9.2-alpine"

// ValkeyInstance holds the connection details for a running Valkey container.
type ValkeyInstance struct {
	// Addr is host:port, e.g. "127.0.0.1:6379".
	Addr string
	// Password is empty for the default no-auth configuration.
	Password  string
	container tc.Container
}

// Stop makes the Valkey endpoint unavailable without removing the fixture.
func (v ValkeyInstance) Stop(ctx context.Context) error {
	if v.container == nil {
		return nil
	}
	return v.container.Stop(ctx, nil)
}

// StartValkey starts an ephemeral Valkey container via Testcontainers and
// registers t.Cleanup to terminate it. Returns ValkeyInstance with the
// mapped address. The test is skipped if Docker is unavailable.
func StartValkey(ctx context.Context, t *testing.T) ValkeyInstance {
	t.Helper()

	if os.Getenv("GATEWAY_TEST_SKIP_VALKEY") != "" {
		t.Skip("Valkey fixture skipped (GATEWAY_TEST_SKIP_VALKEY is set)")
	}

	// Re-use the Redis module — Valkey is wire-compatible.
	c, err := tcredis.Run(ctx, valkeyImage)
	if err != nil {
		t.Skipf("valkey fixture: failed to start container (Docker unavailable?): %v", err)
		return ValkeyInstance{}
	}
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })

	host, err := c.Host(ctx)
	if err != nil {
		t.Fatalf("valkey fixture: host: %v", err)
	}
	port, err := c.MappedPort(ctx, "6379/tcp")
	if err != nil {
		t.Fatalf("valkey fixture: port: %v", err)
	}

	return ValkeyInstance{
		Addr:      fmt.Sprintf("%s:%s", host, port.Port()),
		container: c,
	}
}

// ValkeySentinelInstance is a Valkey primary with one replica and three Sentinels.
type ValkeySentinelInstance struct {
	MasterName    string
	SentinelAddrs []string
	primary       tc.Container
}

// KillPrimary kills the first primary without a clean shutdown, so that the
// Sentinels must detect the failure and promote the replica. Its container keeps
// running: Docker could otherwise give the address to another container while the
// Sentinels still report it as the primary.
func (v ValkeySentinelInstance) KillPrimary(ctx context.Context) error {
	code, _, err := v.primary.Exec(ctx, []string{"killall", "-9", "valkey-server"})
	if err == nil && code != 0 {
		err = fmt.Errorf("killall exited with status %d", code)
	}
	return err
}

const startSentinelsScript = `
for port in 26379 26380 26381; do
  cat > /tmp/$port.conf <<EOF
port $port
sentinel monitor $1 $2 6379 2
sentinel down-after-milliseconds $1 3000
sentinel failover-timeout $1 10000
EOF
  valkey-sentinel /tmp/$port.conf &
done
wait`

// StartValkeySentinel starts a primary, a replica and three Sentinels with a
// quorum of two. Sentinels report container addresses, which the host can only
// reach with Docker on Linux.
func StartValkeySentinel(ctx context.Context, t *testing.T) ValkeySentinelInstance {
	t.Helper()

	if os.Getenv("GATEWAY_TEST_SKIP_VALKEY") != "" {
		t.Skip("Valkey fixture skipped (GATEWAY_TEST_SKIP_VALKEY is set)")
	}
	if runtime.GOOS != "linux" {
		t.Skip("Valkey Sentinel fixture needs a host that can reach container addresses")
	}

	start := func(name, logLine string, occurrences int, cmd ...string) (tc.Container, string) {
		c, err := tc.Run(ctx, valkeyImage, tc.WithCmd(cmd...),
			tc.WithWaitStrategy(wait.ForLog(logLine).WithOccurrence(occurrences)))
		if c != nil {
			t.Cleanup(func() { _ = c.Terminate(context.Background()) })
		}
		if c == nil {
			t.Skipf("valkey fixture: failed to create %s (Docker unavailable?): %v", name, err)
		}
		if err != nil {
			t.Fatalf("valkey fixture: failed to start %s: %v", name, err)
		}
		ip, err := c.ContainerIP(ctx)
		if err != nil {
			t.Fatalf("valkey fixture: %s address: %v", name, err)
		}
		return c, ip
	}

	const masterName = "gateway-state"
	primary, primaryIP := start("primary", "Ready to accept connections", 1, "sh", "-c", `valkey-server --save "" --repl-diskless-sync-delay 0; sleep infinity`)
	start("replica", "Finished with success", 1, "valkey-server", "--save", "", "--replicaof", primaryIP, "6379")
	// Every Sentinel logs its two peers.
	_, sentinelIP := start("sentinels", "+sentinel sentinel", 6, "sh", "-c", startSentinelsScript, "sh", masterName, primaryIP)

	inst := ValkeySentinelInstance{MasterName: masterName, primary: primary}
	for _, port := range []string{"26379", "26380", "26381"} {
		inst.SentinelAddrs = append(inst.SentinelAddrs, net.JoinHostPort(sentinelIP, port))
	}
	return inst
}
