package store

import (
	"database/sql"
	"strings"

	"github.com/RogerBergling/hibp/internal/crypto"
	"github.com/google/uuid"
)

type IPSubnet struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	CIDR        string         `json:"cidr"`
	VLAN        string         `json:"vlan"`
	Gateway     string         `json:"gateway"`
	DNS         string         `json:"dns"`
	Description string         `json:"description"`
	CreatedAt   string         `json:"created_at"`
	UpdatedAt   string         `json:"updated_at"`
	Allocations []IPAllocation `json:"allocations,omitempty"`
}

type IPAllocation struct {
	ID         string `json:"id"`
	SubnetID   string `json:"subnet_id"`
	Address    string `json:"address"`
	State      string `json:"state"`
	ObjectName string `json:"object_name"`
	ObjectType string `json:"object_type"`
	Port       int    `json:"port"`
	Notes      string `json:"notes"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
}

func (s *Store) ListIPPlanner() ([]IPSubnet, error) {
	rows, err := s.db.Query(`SELECT id,name,cidr,vlan,gateway,dns,description,created_at,updated_at
		FROM ip_subnets ORDER BY cidr,name`)
	if err != nil {
		return nil, err
	}
	var subnets []IPSubnet
	byID := make(map[string]int)
	for rows.Next() {
		var subnet IPSubnet
		if err := rows.Scan(&subnet.ID, &subnet.Name, &subnet.CIDR, &subnet.VLAN, &subnet.Gateway,
			&subnet.DNS, &subnet.Description, &subnet.CreatedAt, &subnet.UpdatedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		byID[subnet.ID] = len(subnets)
		subnets = append(subnets, subnet)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	allocRows, err := s.db.Query(`SELECT id,subnet_id,address,state,object_name,object_type,port,notes,
		created_at,updated_at FROM ip_allocations ORDER BY address`)
	if err != nil {
		return nil, err
	}
	defer allocRows.Close()
	for allocRows.Next() {
		var allocation IPAllocation
		if err := allocRows.Scan(&allocation.ID, &allocation.SubnetID, &allocation.Address,
			&allocation.State, &allocation.ObjectName, &allocation.ObjectType, &allocation.Port,
			&allocation.Notes, &allocation.CreatedAt, &allocation.UpdatedAt); err != nil {
			return nil, err
		}
		if index, ok := byID[allocation.SubnetID]; ok {
			subnets[index].Allocations = append(subnets[index].Allocations, allocation)
		}
	}
	return subnets, allocRows.Err()
}

func (s *Store) CreateIPSubnet(subnet IPSubnet) (IPSubnet, error) {
	subnet.ID = uuid.NewString()
	now := crypto.Now()
	subnet.CreatedAt = now
	subnet.UpdatedAt = now
	_, err := s.db.Exec(`INSERT INTO ip_subnets(id,name,cidr,vlan,gateway,dns,description,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?)`, subnet.ID, subnet.Name, subnet.CIDR, subnet.VLAN,
		subnet.Gateway, subnet.DNS, subnet.Description, subnet.CreatedAt, subnet.UpdatedAt)
	return subnet, err
}

func (s *Store) UpdateIPSubnet(subnet IPSubnet) error {
	subnet.UpdatedAt = crypto.Now()
	result, err := s.db.Exec(`UPDATE ip_subnets SET name=?,cidr=?,vlan=?,gateway=?,dns=?,description=?,
		updated_at=? WHERE id=?`, subnet.Name, subnet.CIDR, subnet.VLAN, subnet.Gateway,
		subnet.DNS, subnet.Description, subnet.UpdatedAt, subnet.ID)
	if err != nil {
		return err
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) DeleteIPSubnet(id string) error {
	result, err := s.db.Exec("DELETE FROM ip_subnets WHERE id=?", id)
	if err != nil {
		return err
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) GetIPSubnet(id string) (IPSubnet, error) {
	var subnet IPSubnet
	err := s.db.QueryRow(`SELECT id,name,cidr,vlan,gateway,dns,description,created_at,updated_at
		FROM ip_subnets WHERE id=?`, id).Scan(&subnet.ID, &subnet.Name, &subnet.CIDR, &subnet.VLAN,
		&subnet.Gateway, &subnet.DNS, &subnet.Description, &subnet.CreatedAt, &subnet.UpdatedAt)
	return subnet, err
}

func (s *Store) FindIPAllocation(subnetID, address string) (IPAllocation, error) {
	var allocation IPAllocation
	err := s.db.QueryRow(`SELECT id,subnet_id,address,state,object_name,object_type,port,notes,
		created_at,updated_at FROM ip_allocations WHERE subnet_id=? AND address=?`, subnetID, address).
		Scan(&allocation.ID, &allocation.SubnetID, &allocation.Address, &allocation.State,
			&allocation.ObjectName, &allocation.ObjectType, &allocation.Port, &allocation.Notes,
			&allocation.CreatedAt, &allocation.UpdatedAt)
	return allocation, err
}

func (s *Store) CreateIPAllocation(allocation IPAllocation) (IPAllocation, error) {
	allocation.ID = uuid.NewString()
	now := crypto.Now()
	allocation.CreatedAt = now
	allocation.UpdatedAt = now
	_, err := s.db.Exec(`INSERT INTO ip_allocations(id,subnet_id,address,state,object_name,object_type,
		port,notes,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		allocation.ID, allocation.SubnetID, allocation.Address, allocation.State,
		allocation.ObjectName, allocation.ObjectType, allocation.Port, allocation.Notes,
		allocation.CreatedAt, allocation.UpdatedAt)
	return allocation, err
}

func (s *Store) UpdateIPAllocation(allocation IPAllocation) error {
	allocation.UpdatedAt = crypto.Now()
	result, err := s.db.Exec(`UPDATE ip_allocations SET subnet_id=?,address=?,state=?,object_name=?,
		object_type=?,port=?,notes=?,updated_at=? WHERE id=?`, allocation.SubnetID, allocation.Address,
		allocation.State, allocation.ObjectName, allocation.ObjectType, allocation.Port, allocation.Notes,
		allocation.UpdatedAt, allocation.ID)
	if err != nil {
		return err
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) GetIPAllocation(id string) (IPAllocation, error) {
	var allocation IPAllocation
	err := s.db.QueryRow(`SELECT id,subnet_id,address,state,object_name,object_type,port,notes,
		created_at,updated_at FROM ip_allocations WHERE id=?`, id).
		Scan(&allocation.ID, &allocation.SubnetID, &allocation.Address, &allocation.State,
			&allocation.ObjectName, &allocation.ObjectType, &allocation.Port, &allocation.Notes,
			&allocation.CreatedAt, &allocation.UpdatedAt)
	return allocation, err
}

func (s *Store) DeleteIPAllocation(id string) error {
	result, err := s.db.Exec("DELETE FROM ip_allocations WHERE id=?", id)
	if err != nil {
		return err
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func IsIPPlannerUniqueError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "unique constraint failed") ||
		strings.Contains(text, "constraint failed: unique")
}
