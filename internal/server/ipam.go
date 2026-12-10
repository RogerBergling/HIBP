package server

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/RogerBergling/hibp/internal/store"
)

type ipSubnetRequest struct {
	Name        string `json:"name"`
	CIDR        string `json:"cidr"`
	VLAN        string `json:"vlan"`
	Gateway     string `json:"gateway"`
	DNS         string `json:"dns"`
	Description string `json:"description"`
}

type ipAllocationRequest struct {
	SubnetID   string `json:"subnet_id"`
	Address    string `json:"address"`
	State      string `json:"state"`
	ObjectName string `json:"object_name"`
	ObjectType string `json:"object_type"`
	Port       int    `json:"port"`
	Notes      string `json:"notes"`
}

func parseIPPrefix(raw string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return netip.Prefix{}, errors.New("CIDR must be an IPv4 or IPv6 prefix such as 192.168.10.0/24 or 2001:db8::/64")
	}
	return prefix.Masked(), nil
}

func ipv4Broadcast(prefix netip.Prefix) netip.Addr {
	address := prefix.Masked().Addr().As4()
	value := uint64(binary.BigEndian.Uint32(address[:]))
	hostBits := 32 - prefix.Bits()
	hostMask := uint64(1)<<hostBits - 1
	value |= hostMask
	var result [4]byte
	binary.BigEndian.PutUint32(result[:], uint32(value))
	return netip.AddrFrom4(result)
}

func validateAssignableIP(prefix netip.Prefix, address netip.Addr, label string) error {
	address = address.Unmap()
	if !prefix.Contains(address) {
		return fmt.Errorf("%s %s is outside %s", label, address, prefix)
	}
	if address.Is4() && prefix.Bits() <= 30 {
		network := prefix.Masked().Addr()
		broadcast := ipv4Broadcast(prefix)
		if address == network {
			return fmt.Errorf("%s %s is the network address", label, address)
		}
		if address == broadcast {
			return fmt.Errorf("%s %s is the broadcast address", label, address)
		}
	}
	return nil
}

func validateIPState(state string) (string, error) {
	switch state {
	case "", "static":
		return "static", nil
	case "dhcp", "reservation":
		return state, nil
	default:
		return "", errors.New("state must be dhcp, reservation, or static")
	}
}

func (s *Server) validateIPSubnet(request ipSubnetRequest, existingID string) (store.IPSubnet, error) {
	subnet := store.IPSubnet{
		ID:          existingID,
		Name:        strings.TrimSpace(request.Name),
		VLAN:        strings.TrimSpace(request.VLAN),
		Gateway:     strings.TrimSpace(request.Gateway),
		DNS:         strings.TrimSpace(request.DNS),
		Description: strings.TrimSpace(request.Description),
	}
	if subnet.Name == "" {
		return store.IPSubnet{}, errors.New("subnet name is required")
	}
	if len(subnet.Name) > 120 || len(subnet.VLAN) > 64 || len(subnet.DNS) > 500 || len(subnet.Description) > 2000 {
		return store.IPSubnet{}, errors.New("subnet fields are too long")
	}
	prefix, err := parseIPPrefix(request.CIDR)
	if err != nil {
		return store.IPSubnet{}, err
	}
	subnet.CIDR = prefix.String()
	if subnet.Gateway != "" {
		gateway, err := netip.ParseAddr(subnet.Gateway)
		if err != nil {
			return store.IPSubnet{}, errors.New("gateway must be an IP address")
		}
		gateway = gateway.Unmap()
		if gateway.Is4() != prefix.Addr().Is4() {
			return store.IPSubnet{}, errors.New("gateway address family must match the subnet")
		}
		if err := validateAssignableIP(prefix, gateway, "gateway"); err != nil {
			return store.IPSubnet{}, err
		}
		subnet.Gateway = gateway.String()
	}
	return subnet, nil
}

func (s *Server) validateIPAllocation(request ipAllocationRequest) (store.IPAllocation, error) {
	subnet, err := s.store.GetIPSubnet(strings.TrimSpace(request.SubnetID))
	if err != nil {
		return store.IPAllocation{}, errors.New("subnet not found")
	}
	prefix, err := parseIPPrefix(subnet.CIDR)
	if err != nil {
		return store.IPAllocation{}, errors.New("subnet CIDR is invalid")
	}
	address, err := netip.ParseAddr(strings.TrimSpace(request.Address))
	if err != nil {
		return store.IPAllocation{}, errors.New("address must be an IPv4 or IPv6 address")
	}
	address = address.Unmap()
	if address.Is4() != prefix.Addr().Is4() {
		return store.IPAllocation{}, errors.New("address family must match the subnet")
	}
	if err := validateAssignableIP(prefix, address, "address"); err != nil {
		return store.IPAllocation{}, err
	}
	state, err := validateIPState(strings.ToLower(strings.TrimSpace(request.State)))
	if err != nil {
		return store.IPAllocation{}, err
	}
	allocation := store.IPAllocation{
		SubnetID:   subnet.ID,
		Address:    address.String(),
		State:      state,
		ObjectName: strings.TrimSpace(request.ObjectName),
		ObjectType: strings.TrimSpace(request.ObjectType),
		Port:       request.Port,
		Notes:      strings.TrimSpace(request.Notes),
	}
	if len(allocation.ObjectName) > 200 || len(allocation.ObjectType) > 100 || len(allocation.Notes) > 2000 {
		return store.IPAllocation{}, errors.New("allocation fields are too long")
	}
	if allocation.Port < 0 || allocation.Port > 65535 {
		return store.IPAllocation{}, errors.New("port must be between 1 and 65535, or blank")
	}
	return allocation, nil
}

func (s *Server) handleGetIPPlanner(w http.ResponseWriter, _ *http.Request) {
	subnets, err := s.store.ListIPPlanner()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if subnets == nil {
		subnets = []store.IPSubnet{}
	}
	summary := map[string]int{"subnets": len(subnets)}
	for _, subnet := range subnets {
		summary["allocations"] += len(subnet.Allocations)
		for _, allocation := range subnet.Allocations {
			summary[allocation.State]++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"subnets": subnets, "summary": summary})
}

func (s *Server) handleCreateIPSubnet(w http.ResponseWriter, r *http.Request) {
	var request ipSubnetRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	subnet, err := s.validateIPSubnet(request, "")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, existing := range mustIPSubnets(s) {
		if existing.CIDR == subnet.CIDR {
			writeError(w, http.StatusConflict, "that CIDR already exists")
			return
		}
	}
	created, err := s.store.CreateIPSubnet(subnet)
	if err != nil {
		if store.IsIPPlannerUniqueError(err) {
			writeError(w, http.StatusConflict, "that CIDR already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.store.AddAudit(s.auditActor(r), "ipam-subnet-create", "ip_subnet", created.ID, created.CIDR)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateIPSubnet(w http.ResponseWriter, r *http.Request) {
	existing, err := s.store.GetIPSubnet(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "subnet not found")
		return
	}
	var request ipSubnetRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	subnet, err := s.validateIPSubnet(request, existing.ID)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	prefix, _ := parseIPPrefix(subnet.CIDR)
	allocations, _ := s.store.ListIPPlanner()
	for _, candidate := range allocations {
		if candidate.ID != subnet.ID {
			continue
		}
		for _, allocation := range candidate.Allocations {
			address, err := netip.ParseAddr(allocation.Address)
			if err != nil {
				writeError(w, http.StatusBadRequest, "cannot change CIDR while an allocation address is invalid")
				return
			}
			if err := validateAssignableIP(prefix, address.Unmap(), "allocation"); err != nil {
				writeError(w, http.StatusBadRequest, "cannot change CIDR: "+err.Error())
				return
			}
		}
	}
	if err := s.store.UpdateIPSubnet(subnet); err != nil {
		if store.IsIPPlannerUniqueError(err) {
			writeError(w, http.StatusConflict, "that CIDR already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.store.AddAudit(s.auditActor(r), "ipam-subnet-update", "ip_subnet", subnet.ID, subnet.CIDR)
	updated, err := s.store.GetIPSubnet(subnet.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteIPSubnet(w http.ResponseWriter, r *http.Request) {
	subnet, err := s.store.GetIPSubnet(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "subnet not found")
		return
	}
	if err := s.store.DeleteIPSubnet(subnet.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.store.AddAudit(s.auditActor(r), "ipam-subnet-delete", "ip_subnet", subnet.ID, subnet.CIDR)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleCreateIPAllocation(w http.ResponseWriter, r *http.Request) {
	var request ipAllocationRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	allocation, err := s.validateIPAllocation(request)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := s.store.FindIPAllocation(allocation.SubnetID, allocation.Address); err == nil {
		writeError(w, http.StatusConflict, "that IP is already present in this subnet")
		return
	}
	created, err := s.store.CreateIPAllocation(allocation)
	if err != nil {
		if store.IsIPPlannerUniqueError(err) {
			writeError(w, http.StatusConflict, "that IP is already present in this subnet")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.store.AddAudit(s.auditActor(r), "ipam-allocation-create", "ip_allocation", created.ID,
		created.Address+" "+created.State)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateIPAllocation(w http.ResponseWriter, r *http.Request) {
	existing, err := s.store.GetIPAllocation(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "allocation not found")
		return
	}
	var request ipAllocationRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	allocation, err := s.validateIPAllocation(request)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	allocation.ID = existing.ID
	if found, err := s.store.FindIPAllocation(allocation.SubnetID, allocation.Address); err == nil && found.ID != allocation.ID {
		writeError(w, http.StatusConflict, "that IP is already present in this subnet")
		return
	}
	if err := s.store.UpdateIPAllocation(allocation); err != nil {
		if store.IsIPPlannerUniqueError(err) {
			writeError(w, http.StatusConflict, "that IP is already present in this subnet")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.store.AddAudit(s.auditActor(r), "ipam-allocation-update", "ip_allocation", allocation.ID,
		allocation.Address+" "+allocation.State)
	updated, err := s.store.GetIPAllocation(allocation.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteIPAllocation(w http.ResponseWriter, r *http.Request) {
	allocation, err := s.store.GetIPAllocation(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "allocation not found")
		return
	}
	if err := s.store.DeleteIPAllocation(allocation.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.store.AddAudit(s.auditActor(r), "ipam-allocation-delete", "ip_allocation", allocation.ID, allocation.Address)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func mustIPSubnets(s *Server) []store.IPSubnet {
	subnets, _ := s.store.ListIPPlanner()
	return subnets
}
