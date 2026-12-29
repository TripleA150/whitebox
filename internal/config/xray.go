package config

import (
	"fmt"
	"time"

	"github.com/quyxishi/whitebox/internal/xraypool"
)

type XrayRecord struct {
	InstanceCache InstanceCacheRecord `yaml:"instance_cache,omitempty"`
}

// InstanceCacheRecord configures reuse of xray instances across probes
type InstanceCacheRecord struct {
	// Pointer so that an absent key, which means enabled, is distinguishable from false
	Enabled *bool `yaml:"enabled,omitempty"`

	// Idle time after which an unused instance is closed. Fallbacks to 10m
	TTL time.Duration `yaml:"ttl,omitempty"`

	// Maximum cached instances. Fallbacks to 64.
	//
	// Kept modest on purpose: every entry holds a started instance and the
	// connections it opened, so a large cap trades one memory problem for another
	MaxEntries int `yaml:"max_entries,omitempty"`
}

// Validate ensures the instance cache configuration semantic correctness
func (c *InstanceCacheRecord) Validate() error {
	if c.TTL != 0 && c.TTL < time.Second {
		return fmt.Errorf("xray.instance_cache.ttl must be at least 1s, got %s", c.TTL)
	}
	if c.MaxEntries < 0 {
		return fmt.Errorf("xray.instance_cache.max_entries must be at least 1, got %d", c.MaxEntries)
	}
	return nil
}

// PoolOptions projects the record onto the pool's own options, which hold the defaults
func (c *InstanceCacheRecord) PoolOptions() xraypool.Options {
	return xraypool.Options{
		Enabled:    c.Enabled == nil || *c.Enabled,
		TTL:        c.TTL,
		MaxEntries: c.MaxEntries,
	}.Normalized()
}
