-- IP planning: subnets and individual address assignments. Addresses are
-- unique inside a subnet; state is dhcp, reservation, or static.
CREATE TABLE IF NOT EXISTS ip_subnets (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    cidr TEXT NOT NULL,
    vlan TEXT NOT NULL DEFAULT '',
    gateway TEXT NOT NULL DEFAULT '',
    dns TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_ip_subnets_cidr ON ip_subnets(cidr);

CREATE TABLE IF NOT EXISTS ip_allocations (
    id TEXT PRIMARY KEY,
    subnet_id TEXT NOT NULL,
    address TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'static',
    object_name TEXT NOT NULL DEFAULT '',
    object_type TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(subnet_id, address),
    FOREIGN KEY(subnet_id) REFERENCES ip_subnets(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_ip_allocations_subnet ON ip_allocations(subnet_id);
CREATE INDEX IF NOT EXISTS idx_ip_allocations_address ON ip_allocations(address);
