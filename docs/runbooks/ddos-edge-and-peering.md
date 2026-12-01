# Regional Edge, IXP Peering & Volumetric DDoS Runbook

## 1. Layered Mitigation Architecture
1. **Upstream Transit & Scrubbing Partners:** Volumetric L3/L4 floods exceeding PoP link capacity are steered to scrubbing centers via BGP Flowspec (`gateway/ddos/bgp/exabgp-flowspec.conf.example`) or RTBH only by authorized network operators.
2. **African IXP Peering:** Prefer local peering at **KIXP** (Nairobi), **NAPAfrica** (Johannesburg/Cape Town), and **IXPN** (Lagos) so regional customer traffic avoids 150 ms+ intercontinental hairpins.
3. **Host Kernel Filtering:**
   - Default MVP: `gateway/ddos/nftables-lanticell.conf` + `gateway/ddos/crowdsec-bouncer.yaml`.
   - High PPS: `gateway/ddos/xdp/xdp_drop_filter.c` (XDP).

## 2. Safeguards & Rollback
- **nftables rollback:** `nft delete table inet lanticell_filter` restores host packet acceptance immediately.
- **XDP rollback:** `ip link set dev <NIC> xdp off` detaches the XDP filter without dropping active TCP sessions.
- **PoP Failover:** Mark an unhealthy regional PoP via `PUT /api/v1/operator/edge/pops/{code}` (`healthy: false`) so DNS/steering shifts traffic to its configured `failover_pop_code`.
- **Truth in Capacity:** Never publish Anycast or Gbps scrubbing figures beyond contractually tested partner limits.
