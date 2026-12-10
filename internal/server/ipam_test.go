package server

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/RogerBergling/hibp/internal/store"
)

func TestIPPlannerAPI(t *testing.T) {
	ts, _ := testServer(t)
	resp := request(t, http.MethodPost, ts.URL+"/api/v1/ipam/subnets", "test-token",
		`{"name":"LAN","cidr":"192.168.10.7/24","vlan":"10","gateway":"192.168.10.1","dns":"192.168.10.53"}`)
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("create subnet failed: %d %s", resp.StatusCode, raw)
	}
	var subnet store.IPSubnet
	if err := json.NewDecoder(resp.Body).Decode(&subnet); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if subnet.CIDR != "192.168.10.0/24" || subnet.Gateway != "192.168.10.1" {
		t.Fatalf("unexpected subnet: %+v", subnet)
	}
	payload := `{"subnet_id":"` + subnet.ID + `","address":"192.168.10.10","state":"reservation","object_name":"app01","object_type":"application","port":443}`
	resp = request(t, http.MethodPost, ts.URL+"/api/v1/ipam/allocations", "test-token", payload)
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("create allocation failed: %d %s", resp.StatusCode, raw)
	}
	var allocation store.IPAllocation
	if err := json.NewDecoder(resp.Body).Decode(&allocation); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if allocation.Address != "192.168.10.10" || allocation.State != "reservation" ||
		allocation.Port != 443 || allocation.ObjectName != "app01" {
		t.Fatalf("unexpected allocation: %+v", allocation)
	}
	resp = request(t, http.MethodPost, ts.URL+"/api/v1/ipam/allocations", "test-token",
		`{"subnet_id":"`+subnet.ID+`","address":"192.168.10.0","state":"static"}`)
	if resp.StatusCode != http.StatusBadRequest {
		_ = resp.Body.Close()
		t.Fatalf("expected network address rejection, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
	resp = request(t, http.MethodPost, ts.URL+"/api/v1/ipam/allocations", "test-token",
		`{"subnet_id":"`+subnet.ID+`","address":"192.168.10.255","state":"static"}`)
	if resp.StatusCode != http.StatusBadRequest {
		_ = resp.Body.Close()
		t.Fatalf("expected broadcast rejection, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
	resp = request(t, http.MethodPost, ts.URL+"/api/v1/ipam/allocations", "test-token", payload)
	if resp.StatusCode != http.StatusConflict {
		_ = resp.Body.Close()
		t.Fatalf("expected duplicate conflict, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
	resp = request(t, http.MethodGet, ts.URL+"/api/v1/ipam", "test-token", "")
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		t.Fatalf("get planner failed: %d", resp.StatusCode)
	}
	var planner struct {
		Subnets []store.IPSubnet `json:"subnets"`
		Summary map[string]int   `json:"summary"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&planner); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if len(planner.Subnets) != 1 || len(planner.Subnets[0].Allocations) != 1 ||
		planner.Summary["reservation"] != 1 {
		t.Fatalf("unexpected planner response: %+v", planner)
	}
	resp = request(t, http.MethodPut, ts.URL+"/api/v1/ipam/subnets/"+subnet.ID, "test-token",
		`{"name":"LAN2","cidr":"192.168.11.0/24"}`)
	if resp.StatusCode != http.StatusBadRequest {
		_ = resp.Body.Close()
		t.Fatalf("expected CIDR change to be rejected while allocations exist, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
	resp = request(t, http.MethodPut, ts.URL+"/api/v1/ipam/allocations/"+allocation.ID, "test-token",
		`{"subnet_id":"`+subnet.ID+`","address":"192.168.10.11","state":"static","object_name":"app02","port":8443}`)
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("update allocation failed: %d %s", resp.StatusCode, raw)
	}
	_ = resp.Body.Close()
	resp = request(t, http.MethodDelete, ts.URL+"/api/v1/ipam/allocations/"+allocation.ID, "test-token", "")
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		t.Fatalf("delete allocation failed: %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
	resp = request(t, http.MethodPost, ts.URL+"/api/v1/ipam/subnets", "test-token",
		`{"name":"IPv6 lab","cidr":"2001:db8:1::/64","gateway":"2001:db8:1::1"}`)
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("create IPv6 subnet failed: %d %s", resp.StatusCode, raw)
	}
	var v6store store.IPSubnet
	if err := json.NewDecoder(resp.Body).Decode(&v6store); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	resp = request(t, http.MethodPost, ts.URL+"/api/v1/ipam/allocations", "test-token",
		`{"subnet_id":"`+v6store.ID+`","address":"2001:db8:1::10","state":"static","object_name":"v6-app","port":8443}`)
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Fatalf("create IPv6 allocation failed: %d %s", resp.StatusCode, raw)
	}
	_ = resp.Body.Close()
	resp = request(t, http.MethodDelete, ts.URL+"/api/v1/ipam/subnets/"+subnet.ID, "test-token", "")
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		t.Fatalf("delete subnet failed: %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
}
