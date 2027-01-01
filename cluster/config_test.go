package cluster

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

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
	for _, kind := range []string{"extra", "missing", "duplicate", "reorder", "unknown-field", "root", "suffix", "role"} {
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
