package config

import (
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
)

func TestRelayQuotaValidation(t *testing.T) {
	valid := func() types.Config {
		c := validConfig()
		c.DERP.Server = types.DERPServerConfig{
			Enabled:        true,
			VerifyClients:  true,
			AddRegionToMap: true,
			RegionID:       999,
			STUNAddr:       ":3478",
			PrivateKeyPath: "/var/lib/headscale/derp.key",
		}
		c.DERP.URLs = nil
		c.DERP.Quota.Enabled = true
		c.DERP.Quota.NodeIDs = []string{"42"}

		return c
	}
	c := valid()
	require.NoError(t, Validate(&c))
	require.Equal(t, "expire-node", c.DERP.Quota.Action)
	require.EqualValues(t, 209715200, c.DERP.Quota.LimitBytes)

	for name, mutate := range map[string]func(*types.Config){
		"public maps":             func(c *types.Config) { c.DERP.URLs = Default().DERP.URLs },
		"file maps":               func(c *types.Config) { c.DERP.Paths = []string{"other.yaml"} },
		"unverified":              func(c *types.Config) { c.DERP.Server.VerifyClients = false },
		"external derper":         func(c *types.Config) { c.DERP.Server.Enabled = false },
		"no region":               func(c *types.Config) { c.DERP.Server.AddRegionToMap = false },
		"implicit all nodes":      func(c *types.Config) { c.DERP.Quota.NodeIDs = nil },
		"negative limit":          func(c *types.Config) { c.DERP.Quota.LimitBytes = -1 },
		"action typo":             func(c *types.Config) { c.DERP.Quota.Action = "expire" },
		"bad ID":                  func(c *types.Config) { c.DERP.Quota.NodeIDs = []string{"nodekey:abc"} },
		"zero exempt ID":          func(c *types.Config) { c.DERP.Quota.ExemptNodeIDs = []string{"0"} },
		"empty tag":               func(c *types.Config) { c.DERP.Quota.Tags = []string{"tag:"} },
		"empty ledger":            func(c *types.Config) { c.DERP.Quota.DatabasePath = "" },
		"shared primary database": func(c *types.Config) { c.DERP.Quota.DatabasePath = c.Database.Sqlite.Path },
		"shared private key":      func(c *types.Config) { c.DERP.Quota.DatabasePath = c.Noise.PrivateKeyPath },
	} {
		t.Run(name, func(t *testing.T) {
			c := valid()
			mutate(&c)
			require.Error(t, Validate(&c))
		})
	}

	c = validConfig()
	require.False(t, c.DERP.Quota.Enabled)
	require.NoError(
		t,
		Validate(&c),
		"default public DERP behavior remains valid while quota is disabled",
	)
}
