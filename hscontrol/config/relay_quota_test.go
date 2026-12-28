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
		c.DERP.Quota.LimitBytes = 4096

		return c
	}
	c := valid()
	require.NoError(t, Validate(&c))
	require.Equal(t, "expire-node", c.DERP.Quota.Action)
	require.EqualValues(t, 4096, c.DERP.Quota.LimitBytes)

	for name, mutate := range map[string]func(*types.Config){
		"public maps":             func(c *types.Config) { c.DERP.URLs = Default().DERP.URLs },
		"file maps":               func(c *types.Config) { c.DERP.Paths = []string{"other.yaml"} },
		"unverified":              func(c *types.Config) { c.DERP.Server.VerifyClients = false },
		"external derper":         func(c *types.Config) { c.DERP.Server.Enabled = false },
		"no region":               func(c *types.Config) { c.DERP.Server.AddRegionToMap = false },
		"implicit all nodes":      func(c *types.Config) { c.DERP.Quota.NodeIDs = nil },
		"unset limit":             func(c *types.Config) { c.DERP.Quota.LimitBytes = 0 },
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
	require.Zero(t, c.DERP.Quota.LimitBytes, "quota has no built-in allowance")
	require.NoError(
		t,
		Validate(&c),
		"default public DERP behavior remains valid while quota is disabled",
	)
}

func TestRelayQuotaLimitSources(t *testing.T) {
	const file = `server_url: https://headscale.example.com
derp:
  server:
    enabled: true
    verify_clients: true
    add_region_to_map: true
    region_id: 999
    stun_listen_addr: ":3478"
    private_key_path: /var/lib/headscale/derp.key
  urls: []
  paths: []
  quota:
    enabled: true
    node_ids: ["42"]
`

	for _, tc := range []struct {
		name      string
		fileLimit string
		environ   []string
		want      int64
		valid     bool
		loadError bool
	}{
		{name: "missing allowance"},
		{name: "zero in file", fileLimit: "0"},
		{name: "negative in file", fileLimit: "-1", want: -1},
		{name: "custom file allowance", fileLimit: "1234567", want: 1234567, valid: true},
		{name: "environment only", environ: []string{"HEADSCALE_DERP_QUOTA_LIMIT_BYTES=9876543"}, want: 9876543, valid: true},
		{name: "environment overrides file", fileLimit: "1234567", environ: []string{"HEADSCALE_DERP_QUOTA_LIMIT_BYTES=7654321"}, want: 7654321, valid: true},
		{name: "zero environment overrides positive file", fileLimit: "1234567", environ: []string{"HEADSCALE_DERP_QUOTA_LIMIT_BYTES=0"}},
		{name: "invalid environment cannot fall back", fileLimit: "1234567", environ: []string{"HEADSCALE_DERP_QUOTA_LIMIT_BYTES=invalid"}, loadError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := file
			if tc.fileLimit != "" {
				data += "    limit_bytes: " + tc.fileLimit + "\n"
			}

			loaded, err := LoadData("config.yaml", ".yaml", []byte(data), tc.environ)
			if tc.loadError {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.want, loaded.Config.DERP.Quota.LimitBytes)

			err = Validate(loaded.Config)
			if tc.valid {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "derp.quota.limit_bytes")
			}
		})
	}
}
