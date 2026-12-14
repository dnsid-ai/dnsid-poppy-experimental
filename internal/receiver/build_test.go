package receiver

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadFileConfigStrict(t *testing.T) {
	dir := t.TempDir()
	base := `"organization_name":"x","domain":"shop.p3.test","origin":"https://shop.p3.test","ca_file":"/ca.pem"`
	cases := map[string]string{
		"ok":        `{` + base + `,"allow_private":{"agent.p3.test":["10.79.64.0/24"]}}`,
		"unknown":   `{` + base + `,"extension_enable":true}`,
		"dup":       `{` + base + `,"domain":"other"}`,
		"type":      `{` + base + `,"extension_enabled":"true"}`,
		"neg":       `{` + base + `,"replay_capacity":0}`,
		"float":     `{` + base + `,"replay_capacity":1.5}`,
		"upperhost": `{` + base + `,"allow_private":{"Agent.p3.test":["10.79.64.0/24"]}}`,
		"missing":   `{"domain":"shop.p3.test"}`,
	}
	for name, body := range cases {
		p := filepath.Join(dir, name+".json")
		os.WriteFile(p, []byte(body), 0o600)
		_, err := LoadFileConfig(p)
		if (err == nil) != (name == "ok") {
			t.Errorf("%s: err=%v", name, err)
		}
	}
	c, _ := LoadFileConfig(filepath.Join(dir, "ok.json"))
	if c.ExtensionEnabled || c.ReplayCapacity != 100000 || !strings.HasPrefix(c.AllowPrivate["agent.p3.test"][0], "10.79.64.") {
		t.Errorf("defaults: %+v", c)
	}
}
