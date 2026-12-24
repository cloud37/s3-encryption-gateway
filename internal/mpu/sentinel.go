package mpu

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/cloud37/s3-encryption-gateway/internal/config"
	"github.com/redis/go-redis/v9"
)

// sentinelConnMaxLifetime bounds how long a connection to a former primary is used.
const sentinelConnMaxLifetime = 5 * time.Second

// failoverClient is a client for the primary that Valkey Sentinel reports. Every
// new connection queries all Sentinels in parallel, so one that is down does not
// delay a failover.
// The failover client of go-redis queries one Sentinel until that one fails.
type failoverClient struct {
	redis.UniversalClient
	masterName string
	sentinels  []*redis.Client
}

// newFailoverClient takes the options for the primary. Their Addrs is ignored.
func newFailoverClient(cfg config.ValkeySentinelConfig, opts redis.UniversalOptions) *failoverClient {
	c := &failoverClient{masterName: cfg.MasterName}
	for _, addr := range cfg.Addrs {
		c.sentinels = append(c.sentinels, redis.NewClient(&redis.Options{
			Addr:          addr,
			Username:      cfg.Username,
			Password:      os.Getenv(cfg.PasswordEnv),
			DialTimeout:   opts.DialTimeout,
			ReadTimeout:   opts.ReadTimeout,
			WriteTimeout:  opts.WriteTimeout,
			TLSConfig:     opts.TLSConfig,
			DialerRetries: 1,
			MaxRetries:    1, // replaces a connection from before a Sentinel restart
		}))
	}
	dial := redis.NewDialer(&redis.Options{DialTimeout: opts.DialTimeout, TLSConfig: opts.TLSConfig})
	opts.Addrs = cfg.Addrs[:1]
	opts.ConnMaxLifetime = sentinelConnMaxLifetime
	opts.DialerRetries = 1 // each retry of a command dials again
	opts.Dialer = func(ctx context.Context, network, _ string) (net.Conn, error) {
		primary, err := c.primaryAddr(ctx)
		if err != nil {
			return nil, err
		}
		return dial(ctx, network, primary)
	}
	c.UniversalClient = redis.NewUniversalClient(&opts)
	return c
}

// primaryAddr returns the address that more than half of the Sentinels report. A
// Sentinel that was restarted or partitioned can report a former primary. The
// quorum check covers a configuration that lists only one address.
func (c *failoverClient) primaryAddr(ctx context.Context) (string, error) {
	type reply struct {
		primary string
		err     error
	}
	replies := make(chan reply, len(c.sentinels))
	for _, sentinel := range c.sentinels {
		go func() {
			primary, err := c.query(ctx, sentinel)
			replies <- reply{primary, err}
		}()
	}
	reported := make(map[string]int)
	var errs []error
	for range c.sentinels {
		select {
		case r := <-replies:
			if r.err != nil {
				errs = append(errs, r.err)
				continue
			}
			reported[r.primary]++
			if reported[r.primary] > len(c.sentinels)/2 {
				return r.primary, nil
			}
		case <-ctx.Done():
			return "", c.lookupError(reported, append(errs, ctx.Err()))
		}
	}
	return "", c.lookupError(reported, errs)
}

func (c *failoverClient) query(ctx context.Context, sentinel *redis.Client) (string, error) {
	primary := redis.NewStringSliceCmd(ctx, "SENTINEL", "GET-MASTER-ADDR-BY-NAME", c.masterName)
	_, err := sentinel.Pipelined(ctx, func(p redis.Pipeliner) error {
		p.Do(ctx, "SENTINEL", "CKQUORUM", c.masterName)
		return p.Process(ctx, primary)
	})
	if err == nil && len(primary.Val()) != 2 {
		err = fmt.Errorf("unexpected primary address %q", primary.Val())
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w", sentinel.Options().Addr, err)
	}
	return net.JoinHostPort(primary.Val()[0], primary.Val()[1]), nil
}

func (c *failoverClient) lookupError(reported map[string]int, errs []error) error {
	err := fmt.Errorf("no majority of %d Valkey Sentinels for primary %q (reported: %v)", len(c.sentinels), c.masterName, reported)
	return errors.Join(append([]error{err}, errs...)...)
}

func (c *failoverClient) Close() error {
	err := c.UniversalClient.Close()
	for _, sentinel := range c.sentinels {
		err = errors.Join(err, sentinel.Close())
	}
	return err
}
