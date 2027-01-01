package cluster

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWideAreaConfiguration(t *testing.T) {
	root := filepath.Join(t.TempDir(), "trial")
	m := testMembers(t)
	if err := InitWithOptions(root, m, InitOptions{WideArea: true}); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"n1", "n2", "n3", "client"} {
		cfg, err := loadConfig(filepath.Join(root, role), false)
		if err != nil || !cfg.WideArea || cfg.ID != role {
			t.Fatal("invalid profile", role, err)
		}
		r := cfg.raftConfig()
		if r.LeaderLeaseTimeout != 2*time.Second || r.ElectionTimeout != 3*time.Second || r.HeartbeatTimeout != 3*time.Second {
			t.Fatal("incorrect election timing")
		}
	}
	m[0].App = "192.0.2.1:7443"
	if err := InitWithOptions(filepath.Join(t.TempDir(), "rejected"), m, InitOptions{WideArea: true}); err == nil {
		t.Fatal("WAN enabled public access")
	}
}

func TestConfigRejectsInvalidGroups(t *testing.T) {
	root := filepath.Join(t.TempDir(), "trial")
	list := testMembers(t)
	if err := Init(root, list, false); err != nil {
		t.Fatal(err)
	}
	if err := Init(root, list, false); err == nil {
		t.Fatal("re-initialization accepted")
	}
	dir := filepath.Join(root, "client")
	if err := ValidateClient(dir, false); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, configName)
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"extra", "missing", "duplicate", "reorder", "unknown-field", "root", "suffix", "role", "profile"} {
		t.Run(kind, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			ms := doc["members"].([]any)
			switch kind {
			case "extra":
				doc["members"] = append(ms, ms[0])
			case "missing":
				doc["members"] = ms[:2]
			case "duplicate":
				ms[1] = ms[0]
			case "reorder":
				ms[0], ms[1] = ms[1], ms[0]
			case "unknown-field":
				ms[0].(map[string]any)["invalid"] = true
			case "profile":
				doc["wide_area"] = true
			case "root":
				doc["group"] = ""
			case "role":
				doc["id"] = "n2"
			}
			buf, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "suffix" {
				buf = append(buf, "{}"...)
			}
			if err := os.WriteFile(file, buf, 0600); err != nil {
				t.Fatal(err)
			}
			if err := ValidateClient(dir, false); err == nil {
				t.Fatal("accepted invalid client config")
			}
		})
	}
}
