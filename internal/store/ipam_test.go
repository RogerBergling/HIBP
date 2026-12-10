package store

import "testing"

func TestIPPlannerStore(t *testing.T) {
	s := openAuthTestStore(t)
	subnet, err := s.CreateIPSubnet(IPSubnet{
		Name: "LAN", CIDR: "192.168.10.0/24", VLAN: "10", Gateway: "192.168.10.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	static, err := s.CreateIPAllocation(IPAllocation{
		SubnetID: subnet.ID, Address: "192.168.10.10", State: "static",
		ObjectName: "app01", ObjectType: "application", Port: 443,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateIPAllocation(IPAllocation{
		SubnetID: subnet.ID, Address: "192.168.10.20", State: "reservation",
		ObjectName: "printer", ObjectType: "device",
	}); err != nil {
		t.Fatal(err)
	}
	subnets, err := s.ListIPPlanner()
	if err != nil || len(subnets) != 1 || len(subnets[0].Allocations) != 2 {
		t.Fatalf("unexpected planner: %+v %v", subnets, err)
	}
	found, err := s.FindIPAllocation(subnet.ID, "192.168.10.10")
	if err != nil || found.ID != static.ID {
		t.Fatalf("unexpected allocation lookup: %+v %v", found, err)
	}
	static.ObjectName = "app02"
	static.Port = 8443
	if err := s.UpdateIPAllocation(static); err != nil {
		t.Fatal(err)
	}
	updated, err := s.GetIPAllocation(static.ID)
	if err != nil || updated.ObjectName != "app02" || updated.Port != 8443 {
		t.Fatalf("unexpected updated allocation: %+v %v", updated, err)
	}
	if err := s.DeleteIPAllocation(static.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetIPAllocation(static.ID); err == nil {
		t.Fatal("expected deleted allocation to be gone")
	}
	if err := s.DeleteIPSubnet(subnet.ID); err != nil {
		t.Fatal(err)
	}
	subnets, err = s.ListIPPlanner()
	if err != nil || len(subnets) != 0 {
		t.Fatalf("subnet delete did not cascade: %+v %v", subnets, err)
	}
}
