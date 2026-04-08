#!/usr/bin/env python3
"""
================================================================================
MODULE 1: NETWORK TOPOLOGY & INFRASTRUCTURE (mininet_topo.py)
================================================================================

Custom Mininet Python script for MTD Honeynet MVP.
Implements a dynamic tree-like topology managed by Ryu OpenFlow 1.3 Controller:

TOPOLOGY OVERVIEW:
  ┌─────────────────────────────────────────────────────┐
  │  Ryu Controller (c0) @ 127.0.0.1:6633 (OpenFlow 1.3) │
  └───────────────────────┬─────────────────────────────┘
                          │ (OpenFlow Channel)
                    ┌─────▼────────┐
                    │  Core Switch │ (s1, DPID: 0x0000000000000001)
                    │  OVSSwitch   │
                    └─────┬───┬────┴─────┬─────────┐
        ┌───────────────────┼───┼────────┼─────────┼──────────┐
        │                   │   │        │         │          │
      ┌─▼─┐              ┌─▼─┐ │      ┌─▼─┐     ┌─▼─┐      ┌─▼─┐
      │h1 │              │h2 │ │      │h3 │     │h4 │      │h5 │
      │   │              │   │ │      │   │     │   │      │   │
      │   │              │   │ │      │   │     │   │      │   │
      └───┘              └───┘ │      └───┘     └───┘      └───┘
      Legit             Attacker│       Real     Fake1      Fake2
      Client            Client  │       Server
                                │
                              ┌─▼─┐
                              │h6 │
                              │   │
                              │   │
                              └───┘
                              Fake3

HOST CONFIGURATION (Base Subnet: 10.0.0.0/24):
  - h1: 10.0.0.1/24     MAC: 00:00:00:00:01:01  (Legitimate Client → Real Server)
  - h2: 10.0.0.2/24     MAC: 00:00:00:00:02:02  (Attacker → Honeypots)
  - h3: 10.0.0.10/24    MAC: 00:00:00:00:03:03  (Real Server, IP mutates in controller)
  - h4: 10.0.0.20/24    MAC: 00:00:00:00:04:04  (Decoy/Honeypot 1, initial)
  - h5: 10.0.0.30/24    MAC: 00:00:00:00:05:05  (Decoy/Honeypot 2, initial)
  - h6: 10.0.0.40/24    MAC: 00:00:00:00:06:06  (Decoy/Honeypot 3, initial)

KEY FEATURES:
  1. RemoteController connects to externally-running Ryu manager
  2. OpenFlow 1.3 protocol enabled for advanced match/action support
  3. All links configured with Traffic Control (TCLink) for bandwidth mgmt
  4. Automatic MAC assignment (autoSetMacs=True) with manual overrides for clarity
  5. Tree topology allows centralized switching and controller-based routing policy

DEPENDENCIES:
  - mininet (apt install mininet)
  - ovs-* (included with mininet)
  - ryu-manager (pip install ryu)

EXECUTION INSTRUCTIONS:
  
  [Terminal 1] Start the Ryu controller FIRST:
  $ ryu-manager ryu_controller.py

  [Terminal 2] Start Mininet with custom topology (requires sudo):
  $ cd /path/to/this/script/directory
  $ sudo python3 mininet_topo.py

  This spawns an interactive Mininet CLI where you can:
    mininet> h1 ping h3              # Verify legit path exists
    mininet> h2 nc -zv 10.0.0.20 80  # Attack fake→tarpit triggers
    mininet> help                    # See all Mininet CLI commands

  The controller will monitor network behavior, detect attacks on honeypots,
  and trigger MTD mutation (IP swaps, new decoys) automatically.

TEARDOWN:
  mininet> exit  (leave Mininet CLI)
  $ ps aux | grep ryu   (identify controller PID)
  $ kill <PID>          (stop Ryu controller if needed)

ADVANCED CONFIGURATION:
  - Link Bandwidth: Modify TCLink() parameters in addLink() calls
  - Controller Port: Change port=6633 to 6632 or custom (update ryu_controller.py too)
  - Switch DPID: Ryu auto-assigns; manual assignment via dpid=0x001 parameter
  - Subnet: Change 10.0.0.0/24 to any RFC1918 private subnet

================================================================================
"""

import sys
import time

try:
    from mininet.net import Mininet
    from mininet.node import Controller, OVSSwitch, RemoteController
    from mininet.cli import CLI
    from mininet.log import setLogLevel, info, error
    from mininet.link import TCLink
except ImportError as e:
    raise ImportError(
        f"Mininet dependencies not installed: {e}\n"
        "Fix: sudo apt install mininet openvswitch-switch\n"
        "     pip install mininet"
    ) from e

def topology():
    """
    Construct and launch the MTD Honeynet topology.
    
    This function:
      1. Creates a remote Ryu OpenFlow controller connection
      2. Initializes Mininet network with OVS switches and TCLink
      3. Adds core switch (s1) in star topology
      4. Adds 6 hosts with fixed IPs and MACs
      5. Launches interactive CLI for user interaction
    
    Raises:
        Exception: If switch connection or host creation fails
    """
    try:
        # Configure Ryu remote controller with OpenFlow 1.3 support
        info('\n*** Initializing MTD Honeynet Topology ***\n')
        
        controller = RemoteController(
            'c0', 
            ip='127.0.0.1', 
            port=6633, 
            protocols='OpenFlow13'
        )
        
        # Create network with OVS switches and traffic control links
        net = Mininet(
            controller=controller,
            switch=OVSSwitch,
            link=TCLink,
            autoSetMacs=True
        )
        
        info('*** Adding Ryu OpenFlow 1.3 controller (c0) ***\n')
        net.addController(controller)
        
        info('*** Adding core switch (s1) ***\n')
        # Core switch with manual DPID for clarity (defaults to auto)
        s1 = net.addSwitch('s1', protocols='OpenFlow13')
        info(f'    → s1 added (DPID will be assigned by controller)\n')
        
        info('*** Adding hosts ***\n')
        
        # Host h1: Legitimate client (initiates legit traffic to real server)
        h1 = net.addHost(
            'h1', 
            ip='10.0.0.1/24', 
            mac='00:00:00:00:01:01'
        )
        info(f'    → h1 (Legit Client):    10.0.0.1/24  MAC:00:00:00:00:01:01\n')
        
        # Host h2: Attacker client (probes for vulnerabilities, triggers tarpit)
        h2 = net.addHost(
            'h2', 
            ip='10.0.0.2/24', 
            mac='00:00:00:00:02:02'
        )
        info(f'    → h2 (Attacker Client):  10.0.0.2/24  MAC:00:00:00:00:02:02\n')
        
        # Host h3: Real server (runs Flask/HTTP, dynamically re-assigned IP)
        h3 = net.addHost(
            'h3', 
            ip='10.0.0.10/24', 
            mac='00:00:00:00:03:03'
        )
        info(f'    → h3 (Real Server):     10.0.0.10/24 MAC:00:00:00:00:03:03\n')
        
        # Host h4: First honeypot/decoy (traps attackers targeting fake IPs)
        h4 = net.addHost(
            'h4', 
            ip='10.0.0.20/24', 
            mac='00:00:00:00:04:04'
        )
        info(f'    → h4 (Honeypot 1):      10.0.0.20/24 MAC:00:00:00:00:04:04\n')
        
        # Host h5: Second honeypot/decoy
        h5 = net.addHost(
            'h5', 
            ip='10.0.0.30/24', 
            mac='00:00:00:00:05:05'
        )
        info(f'    → h5 (Honeypot 2):      10.0.0.30/24 MAC:00:00:00:00:05:05\n')
        
        # Host h6: Third honeypot/decoy (initial pool of 3)
        h6 = net.addHost(
            'h6', 
            ip='10.0.0.40/24', 
            mac='00:00:00:00:06:06'
        )
        info(f'    → h6 (Honeypot 3):      10.0.0.40/24 MAC:00:00:00:00:06:06\n')
        
        info('*** Adding links (star topology: all hosts ↔ s1) ***\n')
        
        # Create star topology: each host connects to core switch s1
        # Use TCLink for traffic shaping capabilities
        for idx, h in enumerate([h1, h2, h3, h4, h5, h6], start=1):
            link = net.addLink(s1, h, cls=TCLink)
            info(f'    → Link {idx}: s1 ↔ {h.name} established\n')
        
        info('\n*** Starting network ***\n')
        net.start()
        
        # Allow time for controller discovery
        time.sleep(1)
        info('[OK] Network started. Controller handshake in progress...\n')
        
        # Print quick reference guide
        info('\n╔══════════════════════════════════════════════════════════════╗\n')
        info('║                  MININET CLI QUICK REFERENCE                 ║\n')
        info('╠══════════════════════════════════════════════════════════════╣\n')
        info('║  Legitimate traffic (should route normally):                 ║\n')
        info('║    mininet> h1 ping h3           # Legit client → Real serv  ║\n')
        info('║    mininet> h1 python3 -m http.server 8000                  ║\n')
        info('║                                                              ║\n')
        info('║  Attack simulation (triggers tarpit + regeneration):         ║\n')
        info('║    mininet> h2 nc -zv 10.0.0.20 80  # SYN to honeypot       ║\n')
        info('║    mininet> h2 ping 10.0.0.30       # ICMP to honeypot      ║\n')
        info('║                                                              ║\n')
        info('║  Network diagnostics:                                        ║\n')
        info('║    mininet> dpctl dump-flows       # See OpenFlow rules     ║\n')
        info('║    mininet> dpctl dump-ports       # See switch ports       ║\n')
        info('║    mininet> net                    # Show topology          ║\n')
        info('║    mininet> exit                   # Exit Mininet          ║\n')
        info('╚══════════════════════════════════════════════════════════════╝\n\n')
        
        info('*** Entering Mininet CLI (type "help" for commands) ***\n')
        CLI(net)
        
        info('\n*** Cleaning up network ***\n')
        net.stop()
        info('[OK] Network stopped. Ryu controller must be stopped manually.\n\n')
        
    except KeyboardInterrupt:
        info('\n\n[!] Interrupted by user. Cleaning up...\n')
        net.stop()
        sys.exit(0)
    except Exception as e:
        error(f'\n[ERROR] Topology creation failed: {e}\n')
        sys.exit(1)


if __name__ == '__main__':
    # Set logging level: 'critical', 'error', 'warning', 'info', 'debug'
    setLogLevel('info')
    topology()

