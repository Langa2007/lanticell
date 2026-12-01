-- Lanticell Phase 6 Regional Edge PoPs & DDoS Scrubbing Metadata

CREATE TABLE IF NOT EXISTS edge_pops (
    code TEXT PRIMARY KEY,
    city TEXT NOT NULL,
    region TEXT NOT NULL,
    ixp TEXT NOT NULL,
    scrubbing_partner TEXT NOT NULL DEFAULT '',
    tested_capacity_gbps INTEGER NOT NULL DEFAULT 10,
    anycast_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    healthy BOOLEAN NOT NULL DEFAULT TRUE,
    failover_pop_code TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO edge_pops (code, city, region, ixp, tested_capacity_gbps, anycast_enabled, healthy, failover_pop_code)
VALUES
    ('nbo-01', 'Nairobi', 'east-africa', 'KIXP', 10, FALSE, TRUE, 'jnb-01'),
    ('jnb-01', 'Johannesburg', 'southern-africa', 'NAPAfrica', 20, FALSE, TRUE, 'cpt-01'),
    ('cpt-01', 'Cape Town', 'southern-africa', 'NAPAfrica', 10, FALSE, TRUE, 'jnb-01'),
    ('los-01', 'Lagos', 'west-africa', 'IXPN', 10, FALSE, TRUE, 'jnb-01')
ON CONFLICT (code) DO NOTHING;
