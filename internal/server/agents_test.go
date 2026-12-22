package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/RogerBergling/hibp/internal/helper"
	"github.com/RogerBergling/hibp/internal/store"
)

func postAgentJSON(t *testing.T, serverURL, path, token string, payload any) *http.Response {
	t.Helper()
	body, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, serverURL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestAgentTokenWorksAlongsideSSHKeyAndAcrossAuthSwitch(t *testing.T) {
	ts, db, app := testServerWithApp(t, true)
	host, err := db.CreateHost(store.Host{
		Name: "linux01", Address: "10.0.0.60", Port: 22,
		AuthType: "agent",
	})
	if err != nil {
		t.Fatal(err)
	}
	resp := request(t, http.MethodPost, ts.URL+"/api/v1/hosts/"+host.ID+"/agent", "test-token", `{}`)
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("create agent token: %d %s", resp.StatusCode, raw)
	}
	var created agentCreateResponse
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if created.Token == "" {
		t.Fatal("expected a one-time agent token")
	}
	if err := app.jobHostRunnable(host); err == nil ||
		!strings.Contains(err.Error(), "agent-only") || strings.Contains(err.Error(), "password-auth") {
		t.Fatalf("unexpected agent-only job error: %v", err)
	}
	resp = postAgentJSON(t, ts.URL, "/api/v1/agent/v1/heartbeat", created.Token,
		agentHeartbeat{Platform: "linux", Version: "test"})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("heartbeat before auth switch: %d %s", resp.StatusCode, raw)
	}
	_ = resp.Body.Close()

	update := `{"name":"linux01","address":"10.0.0.60","port":22,"username":"ubuntu","auth_type":"key","key_path":"/home/ops/.ssh/id_ed25519"}`
	resp = request(t, http.MethodPut, ts.URL+"/api/v1/hosts/"+host.ID, "test-token", update)
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("switch host to key auth: %d %s", resp.StatusCode, raw)
	}
	var updated store.Host
	if err := json.NewDecoder(resp.Body).Decode(&updated); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if updated.AuthType != "key" {
		t.Fatalf("expected key auth after update, got %q", updated.AuthType)
	}
	resp = postAgentJSON(t, ts.URL, "/api/v1/agent/v1/heartbeat", created.Token,
		agentHeartbeat{Platform: "linux", Version: "test"})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("existing agent token stopped working after switching to key auth: %d %s", resp.StatusCode, raw)
	}
	_ = resp.Body.Close()
	if err := db.SaveHostKey(store.HostKey{
		HostID: host.ID, KeyType: "ssh-ed25519", Fingerprint: "SHA256:test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := app.jobHostRunnable(updated); err != nil {
		t.Fatalf("key-auth host with an agent token should be eligible for jobs: %v", err)
	}

	resp = request(t, http.MethodPost, ts.URL+"/api/v1/hosts/"+host.ID+"/agent", "test-token", `{}`)
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("create agent token on key-auth host: %d %s", resp.StatusCode, raw)
	}
	var rotated agentCreateResponse
	if err := json.NewDecoder(resp.Body).Decode(&rotated); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	resp = postAgentJSON(t, ts.URL, "/api/v1/agent/v1/heartbeat", created.Token,
		agentHeartbeat{Platform: "linux", Version: "test"})
	if resp.StatusCode != http.StatusUnauthorized {
		_ = resp.Body.Close()
		t.Fatalf("rotated token should invalidate the old token, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
	resp = postAgentJSON(t, ts.URL, "/api/v1/agent/v1/heartbeat", rotated.Token,
		agentHeartbeat{Platform: "linux", Version: "test"})
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("rotated token failed on key-auth host: %d %s", resp.StatusCode, raw)
	}
	_ = resp.Body.Close()
}

func TestAgentTokenRejectedForNetworkHost(t *testing.T) {
	ts, db := testServer(t)
	host, err := db.CreateHost(store.Host{
		Name: "switch01", Address: "10.0.0.62", Port: 161, AuthType: "network",
	})
	if err != nil {
		t.Fatal(err)
	}
	resp := request(t, http.MethodPost, ts.URL+"/api/v1/hosts/"+host.ID+"/agent", "test-token", `{}`)
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "network") {
		t.Fatalf("expected network agent token rejection, got %d %s", resp.StatusCode, raw)
	}
}

func TestAgentTokenSnapshotAndEvents(t *testing.T) {
	ts, db, _ := testServerWithApp(t, true)
	host, err := db.CreateHost(store.Host{
		Name: "win11", Address: "10.0.0.50", Port: 22, Username: "SYSTEM",
		AuthType: "agent",
	})
	if err != nil {
		t.Fatal(err)
	}
	resp := request(t, http.MethodPost, ts.URL+"/api/v1/hosts/"+host.ID+"/agent", "test-token", `{}`)
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("create agent token: %d %s", resp.StatusCode, raw)
	}
	var created agentCreateResponse
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if created.Token == "" {
		t.Fatal("expected a one-time agent token")
	}

	postAgent := func(path string, payload any, token string) *http.Response {
		body, _ := json.Marshal(payload)
		req, err := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	resp = postAgent("/api/v1/agent/v1/heartbeat", agentHeartbeat{Platform: "windows", Version: "test"}, created.Token)
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("heartbeat: %d %s", resp.StatusCode, raw)
	}
	_ = resp.Body.Close()

	facts := helper.Facts{
		OSPrettyName: "Windows 11 Pro", Kernel: "10.0.26100",
		TimeSyncOK: true, TimeSyncSource: "w32time", TimeSyncOffsetKnown: false,
	}
	snapshot := agentSnapshot{
		Facts: &facts,
		Services: &agentServices{
			Running: []string{"Spooler", "W32Time"},
			Failed:  []string{},
		},
	}
	resp = postAgent("/api/v1/agent/v1/snapshot", snapshot, created.Token)
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("snapshot: %d %s", resp.StatusCode, raw)
	}
	_ = resp.Body.Close()
	updated, err := db.GetHost(host.ID)
	if err != nil || updated.Facts == nil || updated.Facts.OSPrettyName != "Windows 11 Pro" {
		t.Fatalf("agent facts not stored: %+v %v", updated.Facts, err)
	}
	baseline, err := db.ListServiceBaseline(host.ID)
	if err != nil || len(baseline) != 2 {
		t.Fatalf("agent service baseline: %+v %v", baseline, err)
	}

	events := []helper.Event{{
		EventID: "win-security-4625-1", Source: "Security/4625", Category: "auth_failure",
		Severity: "warning", Message: "An account failed to log on",
		OccurredAt: time.Now().UTC().Format(time.RFC3339Nano),
	}}
	resp = postAgent("/api/v1/agent/v1/events", agentEvents{Events: events}, created.Token)
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("events: %d %s", resp.StatusCode, raw)
	}
	_ = resp.Body.Close()
	stored, err := db.ListHostEvents(10)
	if err != nil || len(stored) != 1 || stored[0].Category != "auth_failure" {
		t.Fatalf("agent events not stored: %+v %v", stored, err)
	}
	if stored[0].Severity != "critical" {
		t.Fatalf("agent auth failure must be critical: %+v", stored[0])
	}

	resp = postAgent("/api/v1/agent/v1/heartbeat", agentHeartbeat{Platform: "windows", Version: "test"}, "wrong-token")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected bad token rejection, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	resp = request(t, http.MethodDelete, ts.URL+"/api/v1/hosts/"+host.ID+"/agent", "test-token", "")
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("revoke agent: %d %s", resp.StatusCode, raw)
	}
	_ = resp.Body.Close()
	resp = postAgent("/api/v1/agent/v1/heartbeat", agentHeartbeat{Platform: "windows", Version: "test"}, created.Token)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected revoked token rejection, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
	if !strings.Contains(created.Agent.HostName, "win11") {
		t.Fatalf("unexpected agent view: %+v", created.Agent)
	}
}
