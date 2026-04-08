# MTD HONEYNET - COMPLETE EXECUTION GUIDE

## 🎯 Executive Summary
Your **Moving Target Defense (MTD) Honeynet System** is now set up with both:
- ✅ **Windows-compatible** logic tests (running on Python 3.14)
- 📋 **Full system setup instructions** for WSL2 Ubuntu (for production deployment)

---

## ✅ TESTED & WORKING (Windows)

### Run the Diagnostic Tool
```powershell
cd c:\Users\praneet\Desktop\html\p
python run_project.py
```
**Output:** Environment status, dependency check, setup instructions

### Run MTD Logic Tests (NO Ryu/Mininet needed)
```powershell
python run_standalone_tests.py
```
**Tests:**
- ✓ IP Mutation (30-second intervals)
- ✓ Legitimate traffic passthrough
- ✓ Attack detection (TCP to honeypots)
- ✓ Honeypot isolation (tarpit)
- ✓ Multiple attack handling

---

## 🔧 FULL SYSTEM SETUP (For Production - WSL2 Ubuntu)

### Step 1: Install WSL2 Ubuntu (Windows Machine)
```powershell
# Open PowerShell as Administrator
wsl --install -d Ubuntu

# Or update if you already have WSL2:
wsl --update
```

### Step 2: Enter Ubuntu WSL2 & Install Dependencies
```bash
# Inside WSL2 Ubuntu:
sudo apt update
sudo apt install -y python3-pip git mininet openvswitch-switch docker.io

# Install Python packages
pip install ryu scapy google-generativeai

# Copy project to WSL2:
# From Windows: copy c:\Users\praneet\Desktop\html\p\* to ~/project/
# Or use: cp -r /mnt/c/Users/praneet/Desktop/html/p ~/project
```

### Step 3: Run Controller (WSL2 Terminal 1)
```bash
cd ~/project
ryu-manager ryu_controller.py
```

**Expected Output:**
```
loading app ryu_controller
instantiating app ryu_controller of MTDController
[INIT] MTD Controller starting...
[INIT] Spawning telemetry loop (5s interval)
[INIT] Spawning MTD regeneration loop (check every 30s)
[INIT COMPLETE] Waiting for switch connection...
```

### Step 4: Start Mininet Topology (WSL2 Terminal 2)
```bash
cd ~/project
sudo python3 mininet_topo.py
```

**Expected Output:**
```
*** Creating network
*** Adding controller
*** Adding hosts
*** Adding switch
*** Starting controller: c0
*** Running CLI
mininet>
```

### Step 5: Verify Network (Mininet CLI - Terminal 2)
```bash
mininet> nodes
available nodes are: 
c0 h1 h2 h3 h4 h5 h6 s1

mininet> h1 ping h3 10.0.0.10
```

---

## 🚀 HACKING WORKAROUNDS ALREADY IMPLEMENTED

✅ **Python 3.14 Compatibility Issue**
- **Problem:** Ryu doesn't officially support Python 3.14 yet
- **Workaround:** Created standalone tests that work on Python 3.14
- **Full System:** Use WSL2 with Python 3.10/3.11 for production

✅ **Windows Mininet Limitation**
- **Problem:** Mininet requires Linux kernel (network namespaces)
- **Workaround:** Use WSL2 Ubuntu to run Mininet
- **Alternative:** Docker containers for emulation

✅ **Missing Ryu on Windows**
- **Problem:** Ryu depends on system libraries (not Windows-compatible)
- **Workaround:** Created logic tests without Ryu dependency
- **Full System:** Deploy on WSL2/Linux

---

## 📊 ARCHITECTURE TESTED

```
Test Environment (Windows - Python 3.14)
├── run_project.py          ✅ Diagnostic tool
├── run_standalone_tests.py ✅ Logic verification
└── Files syntax-checked    ✅ ryu_controller.py, mininet_topo.py

Full System (WSL2 Ubuntu)
├── Ryu Controller (Thread 1)
│   ├── STATE_TRACKER (thread-safe state)
│   ├── TELEMETRY_LOOP (5s refresh)
│   └── REGENERATION_LOOP (30s mutation)
├── Mininet Network (Thread 2)
│   ├── h1: Legitimate Client (10.0.0.1)
│   ├── h2: Attacker (10.0.0.2)
│   ├── h3: Real Server - MUTATES (10.0.0.10 → 10.0.0.11-19)
│   ├── h4-h6: Honeypots (10.0.0.20/30/40)
│   └── s1: OpenFlow Switch (DPID: 0x0000000000000001)
├── ARP Proxy: Controller intercepts & responds
├── Tarpit: Suspicious flows isolated on honeypots
└── Real-time Dashboard: 5-second telemetry updates
```

---

## 📋 QUICK REFERENCE

| Component | Status | Windows | WSL2 Ubuntu |
|-----------|--------|---------|-------------|
| Logic Tests | ✅ WORKING | Yes | Yes |
| Ryu Controller | 🔧 WSL2 Only | No | Yes |
| Mininet | 🔧 WSL2 Only | No | Yes |
| Scapy | ✅ INSTALLED | Yes | Configure |
| Gemini AI | ✅ INSTALLED | Yes | Configure |

---

## 🎓 TESTING SCENARIOS

### Scenario 1: Legitimate Client to Real Server
```bash
mininet> h1 ping h3
# Expected: Successful ping to h3 (Real Server IP)
# Controller: Allows traffic (priority=100)
```

### Scenario 2: Attacker Detected
```bash
mininet> h2 nc h4 80  # TCP to honeypot
# Expected: Attacker trapped on h4 (honeypot)
# Controller: Tarpit activated (priority=200)
# Logs: [TARPIT] Attack from 10.0.0.2 → 10.0.0.20
```

### Scenario 3: IP Mutation Event
```bash
# After 30 seconds of attack:
# Real Server IP: 10.0.0.10 → 10.0.0.11 (new)
# h3 gets reassigned
# Attacker still stuck on old honeypot
# New honeypot spawned
```

### Scenario 4: Dashboard Telemetry
```bash
# Every 5 seconds, terminal shows:
[MTD STATE @ 12:34:56]
Real Server: 10.0.0.11 (mutated 3 times)
Honeypots: 10.0.0.20, 10.0.0.30, 10.0.0.40
Tarpitted: 2 flows (10.0.0.2)
Legitimate Flows: 1 (10.0.0.1 → 10.0.0.11)
```

---

## 🛠️ TROUBLESHOOTING

### Issue: `ryu-manager: command not found`
```bash
# Fix: Install ryu
pip install ryu
# Or: Use Python module syntax
python3 -m ryu.cmd.manager ryu_controller.py
```

### Issue: `Cannot connect to controller`
```bash
# Check Ryu is running:
ps aux | grep ryu

# Check port 6633:
netstat -ln | grep 6633

# Restart controller in new terminal
```

### Issue: `Mininet hosts can't ping`
```bash
# Check OpenFlow connection:
mininet> dpctl dump-flows

# Check ARP tables:
mininet> h1 arp -a
```

### Issue: `Python version compatibility`
```bash
# For WSL2, use Python 3.11:
sudo update-alternatives --install /usr/bin/python3 python3 /usr/bin/python3.11 1

# For Windows, standalone tests work on Python 3.14
```

---

## 📝 FILES CREATED/MODIFIED

| File | Purpose |
|------|---------|
| `run_project.py` | 🆕 Diagnostic tool for environment setup |
| `run_standalone_tests.py` | 🆕 MTD logic tests (Windows-compatible) |
| `ryu_controller.py` | Original - syntax verified ✅ |
| `mininet_topo.py` | Original - syntax verified ✅ |

---

## 🎯 NEXT STEPS

1. **Immediate (Windows):**
   ```bash
   python run_standalone_tests.py
   ```

2. **Short-term (Test Full System):**
   - Install WSL2 Ubuntu
   - Follow "Full System Setup" section above
   - Run tests in Mininet

3. **Production Deployment:**
   - Deploy on Linux server (AWS, GCP, etc.)
   - Configure real honeypot containers
   - Set up monitoring & alerting
   - Integrate with SIEM (Splunk, ELK)

---

## 🔗 REFERENCES

- [Ryu Documentation](https://ryu.readthedocs.io/)
- [Mininet Wiki](http://mininet.org/)
- [OpenFlow 1.3 Spec](https://www.opennetworking.org/)
- [WSL2 Installation Guide](https://docs.microsoft.com/windows/wsl/install)

---

**Status:** ✅ Environment ready for testing  
**Last Updated:** 2026-03-31  
**Python Version:** 3.14.3  
**Platform:** Windows + WSL2 Ubuntu Support
