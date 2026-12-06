package server

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/RogerBergling/hibp/internal/store"
)

func TestNormalizeWebMonitorURL(t *testing.T) {
	tests := []struct {
		input string
		want  string
		ok    bool
	}{
		{"example.com", "https://example.com", true},
		{"https://Example.COM/", "https://example.com", true},
		{"http://example.com/path#frag", "http://example.com/path", true},
		{"https://example.com/health?full=1", "https://example.com/health?full=1", true},
		{"ftp://example.com", "", false},
		{"https://user:pass@example.com", "", false},
		{"", "", false},
	}
	for _, test := range tests {
		got, err := normalizeWebMonitorURL(test.input)
		if test.ok && (err != nil || got != test.want) {
			t.Fatalf("%q: got %q, %v; want %q", test.input, got, err, test.want)
		}
		if !test.ok && err == nil {
			t.Fatalf("%q: expected an error, got %q", test.input, got)
		}
	}
}

func TestParseWebMonitorImportData(t *testing.T) {
	entries := parseWebMonitorImportData(`name,url
# comment
https://one.example
status.example.com
My Service,https://two.example/health
https://three.example/?a=1,b=2
`)
	if len(entries) != 4 {
		t.Fatalf("unexpected entries: %+v", entries)
	}
	if entries[0].URL != "https://one.example" || entries[0].Name != "" {
		t.Fatalf("unexpected first entry: %+v", entries[0])
	}
	if entries[1].URL != "status.example.com" {
		t.Fatalf("unexpected bare host entry: %+v", entries[1])
	}
	if entries[2].Name != "My Service" || entries[2].URL != "https://two.example/health" {
		t.Fatalf("unexpected named entry: %+v", entries[2])
	}
	if entries[3].URL != "https://three.example/?a=1,b=2" {
		t.Fatalf("comma in URL was split: %+v", entries[3])
	}
}

func TestWebMonitorImportAPI(t *testing.T) {
	ts, db := testServer(t)
	existing, err := db.CreateMonitor(store.Monitor{
		Name: "Existing", Type: "http", Target: "https://existing.example",
		Warning: 400, Critical: 500, IntervalSeconds: 60, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	initial, err := db.ListMonitors()
	if err != nil {
		t.Fatal(err)
	}
	initialCount := len(initial)
	payload := `{
		"data":"https://one.example\nMy Service,https://two.example/health\nexisting.example\nnot a url\n",
		"dry_run":true
	}`
	resp := request(t, http.MethodPost, ts.URL+"/api/v1/monitors/import", "test-token", payload)
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("dry run failed: %d %s", resp.StatusCode, raw)
	}
	var dry webMonitorImportResponse
	if err := json.NewDecoder(resp.Body).Decode(&dry); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if !dry.DryRun || dry.Created != 2 || dry.Skipped != 1 || dry.Errors != 1 {
		t.Fatalf("unexpected dry run: %+v", dry)
	}
	monitors, err := db.ListMonitors()
	if err != nil || len(monitors) != initialCount {
		t.Fatalf("dry run created monitors: %d, want %d (%v)", len(monitors), initialCount, err)
	}

	payload = `{
		"data":"https://one.example\nMy Service,https://two.example/health\nexisting.example\nnot a url\n",
		"interval_seconds":60,
		"warning_ms":400,
		"critical_ms":500,
		"dry_run":false
	}`
	resp = request(t, http.MethodPost, ts.URL+"/api/v1/monitors/import", "test-token", payload)
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("import failed: %d %s", resp.StatusCode, raw)
	}
	var committed webMonitorImportResponse
	if err := json.NewDecoder(resp.Body).Decode(&committed); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if committed.DryRun || committed.Created != 2 || committed.Skipped != 1 || committed.Errors != 1 {
		t.Fatalf("unexpected import result: %+v", committed)
	}
	monitors, err = db.ListMonitors()
	if err != nil || len(monitors) != initialCount+2 {
		t.Fatalf("monitors after import: %d, want %d (%v)", len(monitors), initialCount+2, err)
	}
	byName := make(map[string]store.Monitor, len(monitors))
	for _, monitor := range monitors {
		byName[monitor.Name] = monitor
	}
	if byName["one.example"].Target != "https://one.example" ||
		byName["My Service"].Target != "https://two.example/health" {
		t.Fatalf("unexpected imported monitors: %+v", byName)
	}
	if byName["one.example"].IntervalSeconds != 60 || byName["one.example"].Warning != 400 ||
		byName["one.example"].Critical != 500 || !byName["one.example"].Enabled {
		t.Fatalf("unexpected imported defaults: %+v", byName["one.example"])
	}
	if existing.Target != "https://existing.example" {
		t.Fatalf("existing monitor changed: %+v", existing)
	}
}
