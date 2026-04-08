# Moving Target Defense (MTD) + Dynamic Honeynet MVP

**Production-Grade Minimum Viable Product** for advanced cyber defense using Software-Defined Networking (SDN), Ryu OpenFlow 1.3 controller, and Mininet emulation.

---

## 📋 Executive Summary

This system implements a **self-mutating network defense** architecture that:

1. **Detects & Traps Attackers** — Identifies suspicious traffic targeting honeypots and locks them into isolated "tarpitted" flows
2. **Mutates in Real-Time** — Automatically regenerates the real server's IP address every 30 seconds after an attack
3. **Spawns New Decoys** — Dynamically creates fresh honeypot containers to replace retired ones
4. **Live Dashboard** — Matrix-style terminal output showing current network state every 5 seconds

**Key Advantage:** By constantly shifting the network topology and IP addresses, legitimate traffic flows smoothly while attackers are caught, isolated, and trapped on decoys.

---

## 🏗️ Architecture

```
┌──────────────────────────────────────────────────┐
│  Host Machine (Ubuntu/WSL2)                      │
│                                                  │
│  ┌─────────────────────────────────────────┐   │
│  │ Ryu OpenFlow 1.3 Controller             │   │
│  │ (Thread: STATE_TRACKER)                 │   │
│  │ (Thread: TELEMETRY_LOOP @ 5s)          │   │
│  │ (Thread: REGENERATION_LOOP @ 30s)      │   │
│  └─────────────────┬───────────────────────┘   │
│                    │ (OpenFlow 6633/tcp)       │
│  ┌─────────────────▼───────────────────────┐   │
│  │ Mininet Network Emulator                │   │
│  │                                          │   │
│  │  ┌──────────────────────────────────┐  │   │
│  │  │ OVS Core Switch (s1)             │  │   │
│  │  │ - Port 1: h1 (Legit Client)      │  │   │
│  │  │ - Port 2: h2 (Attacker)          │  │   │
│  │  │ - Port 3: h3 (Real Server)       │  │   │
│  │  │ - Port 4-6: h4-h6 (Honeypots)    │  │   │
│  │  └──────────────────────────────────┘  │   │
│  │                                          │   │
│  │  h3 (Real) at 10.0.0.10  <- MUTATES   │   │
│  │  h4-h6 (Decoys) at 10.0.0.20/30/40   │   │
│  └──────────────────────────────────────┘   │
│                                              │
│  ┌─────────────────────────────────────────┐   │
│  │ Docker (async honeypot spawning)        │   │
│  │ - New containers on port 50-99 range   │   │
│  └─────────────────────────────────────────┘   │
└──────────────────────────────────────────────┘
```

### Component Breakdown

| Component | Role | Module |
|-----------|------|--------|
| **mininet_topo.py** | Network topology definition (star: 6 hosts, 1 core switch) | MODULE 1 |
| **ryu_controller.py** | OpenFlow agent, ARP proxy, attack detection, regeneration | MODULES 2-5 |
| **spawner.sh** | Docker container factory for honeypots | MODULE 4 |
| **README.md** | Setup & execution guide | Docs |

---

## 📦 Prerequisites

### System Requirements
- **OS:** Ubuntu 22.04 LTS (or WSL2 on Windows)
- **Memory:** ≥4GB RAM (2GB Mininet + 2GB Ryu/Docker)
- **Disk:** ≥10GB (for Docker images)
- **CPU:** ≥2 cores

### Software Dependencies

```bash
# Step 1: Install system packages
sudo apt update
sudo apt install -y \
    python3-pip \
    python3-dev \
    mininet \
    openvswitch-switch \
    openvswitch-testcontroller \
    docker.io

# Step 2: Install Python packages
pip3 install --upgrade pip
pip3 install ryu scapy

# Step 3: Enable Docker daemon
sudo usermod -aG docker $USER
sudo systemctl start docker
sudo systemctl enable docker

# Step 4: Create Docker network for Mininet
sudo docker network create mininet

# Verify installations
mininet --version
ryu-manager --version
docker network ls
```

---

## 🚀 Quick Start

### Terminal 1: Start Ryu Controller

```bash
cd /path/to/mtd-honeynet
sudo ryu-manager ryu_controller.py
```

**Expected Output:**
```
[INFO    ] 12:34:56 → [INIT] MTD Controller starting...
[INFO    ] 12:34:56 → [INIT] Spawning telemetry loop (5s interval)
[INFO    ] 12:34:56 → [INIT] Spawning MTD regeneration loop (check every 30s)
[INFO    ] 12:34:57 → [SWITCH] Switch connected (DPID=0x0000000000000001)
[INFO    ] 12:34:57 → [FLOW] Installed table-miss rule on DPID=0x0000000000000001
```

### Terminal 2: Start Mininet Network

```bash
cd /path/to/mtd-honeynet
chmod +x spawner.sh
sudo python3 mininet_topo.py
```

**Expected Output:**
```
*** Initializing MTD Honeynet Topology ***
*** Adding Ryu OpenFlow 1.3 controller (c0) ***
*** Adding core switch (s1) ***
*** Adding hosts ***
    → h1 (Legit Client):    10.0.0.1/24  MAC:00:00:00:00:01:01
    → h2 (Attacker Client):  10.0.0.2/24  MAC:00:00:00:00:02:02
    → h3 (Real Server):     10.0.0.10/24 MAC:00:00:00:00:03:03
    → h4 (Honeypot 1):      10.0.0.20/24 MAC:00:00:00:00:04:04
    → h5 (Honeypot 2):      10.0.0.30/24 MAC:00:00:00:00:05:05
    → h6 (Honeypot 3):      10.0.0.40/24 MAC:00:00:00:00:06:06

*** Starting network ***
*** Entering Mininet CLI (type "help" for commands) ***
mininet>
```

---

## 📊 Live Telemetry Dashboard

Every 5 seconds, the controller prints the current network state:

```
╔════════════════════════════════════════════════════════╗
║            MTD HONEYNET - TREE STATE (Live)            ║
╠════════════════════════════════════════════════════════╣
║  🕐 Timestamp:      12:35:45                            ║
║  🎯 Real IP:        10.0.0.10                     ║
║  🍯 Active Honeypots: (3)
║      1. 10.0.0.20
║      2. 10.0.0.30
║      3. 10.0.0.40
║  ⚠️  Tarpitted Attackers: 0
╚════════════════════════════════════════════════════════╝
```

---

## 🧪 Operational Testing

### Test 1: Verify Legitimate Path

```bash
mininet> h1 ping -c 3 h3

PING 10.0.0.10 from 10.0.0.1
connect: Network is unreachable
```

*Note:* First ping may fail; wait for ARP resolution.

```bash
mininet> h1 ping -c 3 h3

PING 10.0.0.10 from 10.0.0.1
56 bytes from 10.0.0.10: icmp_seq=0 ttl=64  time=1.234 ms
56 bytes from 10.0.0.10: icmp_seq=1 ttl=64  time=0.892 ms
56 bytes from 10.0.0.10: icmp_seq=2 ttl=64  time=0.756 ms
```

✅ **Result:** Legit traffic flows freely (fast-path → priority=100)

---

### Test 2: Simulate Attack (TCP SYN Scan)

```bash
mininet> h2 nc -zv 10.0.0.20 80
nc: connect to 10.0.0.20 port 80 (tcp) failed: Connection timed out
```

**Watch Terminal 1 (Controller):**
```
[WARNING] 12:36:15 → [ATTACK] TCP SYN to honeypot 10.0.0.20 from 00:00:00:00:02:02 (10.0.0.2)
[DEBUG  ] 12:36:15 → [FLOW] Installed tarpit BLOCK rule: 00:00:00:00:02:02 → 10.0.0.10
[DEBUG  ] 12:36:15 → [FLOW] Installed tarpit REDIRECT rule: 00:00:00:00:02:02 → port 4
[WARNING] 12:36:15 → [ALERT] ========== ATTACKER TARPITTED ==========
[WARNING] 12:36:15 → [ALERT] MAC: 00:00:00:00:02:02  →  Trapped on honeypot (IP: 10.0.0.20, Port: 4)
[WARNING] 12:36:15 → [ALERT] Access to real server blocked for 60s; regeneration in 30s
```

✅ **Result:** Attack detected! MAC tarpitted (priority=200 rules applied)

---

### Test 3: Watch Automatic Regeneration

After attacker remains tarpitted for 30 seconds:

**Controller Output:**
```
[WARNING] 12:36:45 → [REGEN] 1 attacker(s) timed out → triggering regeneration
[INFO    ] 12:36:45 → [MTD] ========== STARTING TREE REGENERATION ==========
[INFO    ] 12:36:45 → [MTD] Real IP mutation: 10.0.0.10 → 10.0.0.14
[DEBUG  ] 12:36:45 → [FLOW] Flushing all flows from switch DPID=1
[INFO    ] 12:36:45 → [SPAWN] New honeypot spawned (async): 10.0.0.68
[INFO    ] 12:36:45 → [TRAP] Retired honeypot from rotation: 10.0.0.20
[INFO    ] 12:36:45 → [MTD] ========== REGENERATION COMPLETE ==========
[INFO    ] 12:36:45 → [MTD] Cleared 1 tarpitted MACs after regeneration
```

**Dashboard Update (next 5s refresh):**
```
║  🎯 Real IP:        10.0.0.14                     ║
║  🍯 Active Honeypots: (3)
║      1. 10.0.0.30
║      2. 10.0.0.40
║      3. 10.0.0.68  ← NEW!
```

✅ **Result:** Real IP mutated! Old honeypot retired, new one spawned.

---

## 📚 Detailed Command Reference

### Mininet CLI Commands

#### Examine Topology

```bash
mininet> net
h1 h1-eth0:s1-eth1
h2 h2-eth0:s1-eth2
h3 h3-eth0:s1-eth3
h4 h4-eth0:s1-eth4
h5 h5-eth0:s1-eth5
h6 h6-eth0:s1-eth6
s1 lo:  s1-eth1:h1-eth0 s1-eth2:h2-eth0 s1-eth3:h3-eth0 s1-eth4:h4-eth0 s1-eth5:h5-eth0 s1-eth6:h6-eth0
```

#### View OpenFlow Rules (Switches)

```bash
mininet> dpctl dump-flows

NXST_FLOW reply (xid=0x4):
 cookie=0x0, duration=45.234s, table=0, n_packets=3, n_bytes=126, priority=0,actions=CONTROLLER:65535
 cookie=0x0, duration=42.111s, table=0, n_packets=12, n_bytes=504, priority=100,in_port=1,dl_type=0x800,nw_dst=10.0.0.10,actions=output:3
 cookie=0x0, duration=10.523s, table=0, n_packets=5, n_bytes=210, priority=200,dl_src=00:00:00:00:02:02,in_port=2,actions=output:4
 cookie=0x0, duration=10.523s, table=0, n_packets=0, n_bytes=0, priority=200,dl_src=00:00:00:00:02:02,dl_type=0x800,nw_dst=10.0.0.10,actions=drop
```

#### Start HTTP Server on Real Host

```bash
mininet> h3 python3 -m http.server 8000 &
mininet> h1 wget -q http://10.0.0.10:8000/index.html -O -
```

#### Generate Traffic Load

```bash
mininet> h1 iperf -c 10.0.0.10 -t 60 &  # Throughput test
mininet> h2 hping3 10.0.0.30 -i 100     # Honeypot probing
```

#### Monitor Host Activity

```bash
mininet> h1 tcpdump -i h1-eth0 'tcp or arp' -n
mininet> h3 netstat -tulnp | grep LISTEN
```

---

## 🔐 Security Considerations

### Threat Model

| Threat | Detection | Mitigation |
|--------|-----------|-----------|
| **Port Scanning** | TCP SYN to honeypot → priority=200 redirect | Traffic locked to honeypot; regeneration triggered |
| **Service Probing** | HTTP GET to 10.0.0.20-40 | Attacker isolated; real IP hidden behind mutation |
| **ARP Spoofing** | ARP requests only answered by controller | Controller proxies; switch cannot be poisoned |
| **DoS on Controller** | Multiple rapid packet-ins | Ryu handles gracefully; flow caching at switch level |

### Assumptions

- Network is split-brain (attacker cannot see controller-to-switch comms)
- Mininet hostnames/MACs not compromised
- Docker daemon runs with privilege (required for network NS)

### Best Practices

1. **Production Deployment:** Run controller in isolated VLAN; use TLS for OpenFlow
2. **Rate Limiting:** Add iptables rules to limit packet-in rate
3. **Logging:** Forward logs to centralized SIEM (Splunk, ELK Stack)
4. **Monitoring:** Alert on tarpit events; correlate with threat intel

---

## 🛠️ Troubleshooting

### Issue: "Controller not found" Error

**Symptom:**
```
Could not connect to tcp:127.0.0.1:6633
```

**Solution:** Ensure Terminal 1 Ryu is still running:
```bash
ps aux | grep ryu-manager
# Should show: ryu-manager ryu_controller.py
```

---

### Issue: No Connectivity Between Hosts

**Symptom:**
```
mininet> h1 ping h3
PING 10.0.0.10 from 10.0.0.1
connect: Network is unreachable
```

**Solution:** 
1. Wait 5-10 seconds for controller to discover hosts
2. Check switch connection: `mininet> dpctl dump-desc`
3. Verify ARP resolution: `mininet> h1 arp -a`

---

### Issue: Docker Network Errors

**Symptom:**
```
docker: Error response from daemon: Error creating network
```

**Solution:**
```bash
sudo docker network rm mininet  # Remove stale network
sudo docker network create mininet
```

---

### Issue: spawner.sh Fails to Assign IP

**Symptom:**
```
[WARNING] Failed to assign IP 10.0.0.50 to container
```

**Solution:** Manually check:
```bash
sudo docker exec honeypot-10.0.0.50 ip addr show
sudo docker exec honeypot-10.0.0.50 ip addr add 10.0.0.50/24 dev eth0
```

---

## 📈 Performance Metrics

Run these tests to benchmark your setup:

```bash
# Latency (legit path vs honeypot redirect)
mininet> h1 ping h3 -c 100 | tail -n 3
mininet> h2 ping h4 -c 100 | tail -n 3  # After tarpitting

# Throughput (legitimate)
mininet> h1 iperf -c h3 -t 30 -P 4

# Flow installation time
# Watch controller logs for [FLOW] timestamps
```

---

## 📝 File Organization

```
mtd-honeynet/
├── README.md                      # This file
├── mininet_topo.py               # MODULE 1: Topology
├── ryu_controller.py             # MODULES 2-5: Controller + Logic
├── spawner.sh                    # MODULE 4: Honeypot spawner
└── logs/
    └── mtd_spawner.log           # Docker spawn audit trail
```

---

## 🎓 Learning Resources

### OpenFlow 1.3 Concepts (ryu_controller.py)

- **OFPMatch:** Packet matching criteria (ethertype, ports, IPs)
- **OFPAction:** Forwarding actions (output, drop, modify headers)
- **Priority:** Flow precedence (0-65535; higher = checked first)
- **FlowMod:** Install/modify switch rules from controller

### Mininet Network Emulation

- **OVS Switch (s1):** Virtual OpenFlow switch in userspace
- **Hosts (h1-h6):** Linux containers with own network namespaces
- **TCLink:** Traffic control for bandwidth simulation

### SDN & MTD Papers

- "Moving Target Defense Strategies" (Jafarian et al., 2014)
- "SDN Security: Challenges and Opportunities" (Ndiaye et al., 2016)

---

## 📞 Support & Contributing

For questions or issues:

1. Check logs: `$HOME/.ryu/`, `/tmp/mtd_spawner.log`
2. Enable debug mode: Export `RYU_LOGGING_CONFIG_FILE=debug.conf`
3. Capture packet traces: `mininet> tcpdump -i any -w capture.pcap`

---

## 📄 License & Citation

This project is provided for **educational & research purposes**.

**Citation (BibTeX):**
```bibtex
@misc{mtd_honeynet_2024,
  title={Moving Target Defense + Dynamic Honeynet MVP},
  author={Principal Cybersecurity Network Architect & Lead Python SDN Developer},
  year={2024},
  howpublished={\url{https://github.com/your-org/mtd-honeynet}}
}
```

---

**Last Updated:** March 31, 2024 | Version 1.0 (MVP)

