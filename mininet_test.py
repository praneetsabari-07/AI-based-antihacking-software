"""
Mininet Network Topology for Zenith Security System Testing
Simulates 100-node network with realistic and attack traffic.
"""

import logging
import time
import random
import threading
from typing import Dict, List, Tuple, Any

logger = logging.getLogger(__name__)

try:
    from mininet.net import Mininet
    from mininet.node import Controller, Host, Switch
    from mininet.link import TCLink
    from mininet.topo import Topo
    from mininet.util import dumpNodeConnections
    from mininet.cli import CLI
    MININET_AVAILABLE = True
except Exception as e:
    logger.warning(f"Mininet unavailable: {e}")
    # Mininet not installed in this environment — provide safe fallbacks
    Mininet = None
    Controller = None
    Host = None
    Switch = None
    TCLink = None
    class Topo:  # minimal fallback base
        def __init__(self, *args, **kwargs):
            pass

    def dumpNodeConnections(hosts):
        return None

    def CLI(net):
        raise RuntimeError("Mininet not installed; CLI unavailable in this environment")

    MININET_AVAILABLE = False


class ZenithTestTopology(Topo):
    """
    Topology for Zenith security testing.
    - 1 SDN switch (core)
    - 5 edge switches (distribution layer)
    - 20 hosts per edge switch (100 hosts total)
    """
    
    def __init__(self, num_hosts_per_edge: int = 20, num_edge_switches: int = 5):
        """Build topology."""
        super().__init__()
        
        self.num_hosts = num_hosts_per_edge * num_edge_switches
        
        # Create core switch
        core_switch = self.addSwitch('core', cls=Switch)
        
        # Create edge switches and connect hosts
        for edge_idx in range(num_edge_switches):
            edge_switch = self.addSwitch(f'edge_{edge_idx}', cls=Switch)
            
            # Connect edge to core
            self.addLink(edge_switch, core_switch, bw=1000)  # 1000 Mbps link
            
            # Add hosts to edge switch
            for host_idx in range(num_hosts_per_edge):
                host_id = edge_idx * num_hosts_per_edge + host_idx
                host = self.addHost(
                    f'h{host_id}',
                    ip=f'10.0.{edge_idx}.{host_idx + 1}',
                    cls=Host,
                )
                
                # Connect host to edge switch
                self.addLink(
                    host, edge_switch,
                    bw=100,  # 100 Mbps link
                    delay='5ms',
                    loss=0.1  # 0.1% loss
                )


class TrafficGenerator:
    """Generate realistic and attack traffic for testing."""
    
    @staticmethod
    def generate_normal_traffic(hosts: List, duration_sec: int = 60):
        """Generate benign traffic (80% of total)."""
        logger.info(f"Generating normal traffic for {duration_sec} seconds")
        
        start_time = time.time()
        packets_sent = 0
        
        while time.time() - start_time < duration_sec:
            # Random pair of hosts
            src = random.choice(hosts)
            dst = random.choice([h for h in hosts if h != src])
            
            # Simulate HTTP request
            src.cmd(f"ping -c 1 {dst.IP()} > /dev/null 2>&1 &")
            
            packets_sent += 1
            time.sleep(0.01)  # 100 requests/sec
        
        logger.info(f"Generated {packets_sent} normal traffic packets")
        return packets_sent
    
    @staticmethod
    def generate_port_scan_attack(attacker: Any, target_hosts: List[Any], duration_sec: int = 30):
        """
        Simulate port scan attack (Nmap-style).
        Single attacker scans multiple targets on different ports.
        """
        logger.info(f"Generating port scan attack from {attacker.IP()}")
        
        ports = [22, 80, 443, 3306, 5432, 8080, 9090]
        packets_sent = 0
        
        for _ in range(duration_sec):
            for target in target_hosts[:5]:  # Scan 5 targets
                for port in ports:
                    # Use nc to probe ports (simulates port scan)
                    attacker.cmd(f"timeout 1 nc -zv -w 1 {target.IP()} {port} > /dev/null 2>&1 &")
                    packets_sent += 1
            
            time.sleep(1)
        
        logger.info(f"Generated {packets_sent} port scan packets from {attacker.IP()}")
        return packets_sent
    
    @staticmethod
    def generate_ddos_attack(attackers: List[Any], target: Any, duration_sec: int = 30):
        """
        Simulate DDoS attack (SYN flood).
        Multiple attackers send rapid packets to single target.
        """
        logger.info(f"Generating DDoS attack on {target.IP()}")
        
        packets_sent = 0
        start_time = time.time()
        
        def attacker_flood(attacker: Any):
            nonlocal packets_sent
            count = 0
            while time.time() - start_time < duration_sec:
                # Simulate rapid GET requests
                attacker.cmd(f"curl -s http://{target.IP()}:80 > /dev/null 2>&1 &")
                count += 1
                if count % 100 == 0:
                    packets_sent += 100
                time.sleep(0.001)  # Minimize delay between requests
        
        # Start attack from multiple hosts in parallel
        threads = []
        for attacker in attackers:
            t = threading.Thread(target=attacker_flood, args=(attacker,))
            t.start()
            threads.append(t)
        
        # Wait for all attackers
        for t in threads:
            t.join()
        
        logger.info(f"Generated {packets_sent} DDoS packets to {target.IP()}")
        return packets_sent
    
    @staticmethod
    def generate_brute_force_attack(attacker: Any, target: Any, duration_sec: int = 30):
        """
        Simulate brute-force SSH attack.
        Rapid login attempts with different passwords.
        """
        logger.info(f"Generating brute-force attack from {attacker.IP()} to {target.IP()}")
        
        passwords = ['password', '123456', 'admin', 'root', 'qwerty']
        packets_sent = 0
        
        # Enable SSH on target
        target.cmd("service ssh start > /dev/null 2>&1 &")
        time.sleep(2)
        
        for _ in range(duration_sec):
            for password in passwords:
                # Attempt SSH login
                attacker.cmd(
                    f"timeout 2 sshpass -p {password} ssh -o StrictHostKeyChecking=no "
                    f"user@{target.IP()} exit > /dev/null 2>&1 &"
                )
                packets_sent += 1
            time.sleep(1)
        
        logger.info(f"Generated {packets_sent} brute-force attempts")
        return packets_sent


class ZenithNetworkTest:
    """Comprehensive network testing with Zenith security."""
    
    @staticmethod
    def run_full_test_scenario(duration_minutes: int = 5):
        """
        Run complete test scenario:
        - 80% normal traffic
        - 20% various attacks
        """
        logging.basicConfig(level=logging.INFO)
        
        logger.info("=== Starting Zenith Network Test Scenario ===")
        logger.info(f"Duration: {duration_minutes} minutes")
        
        if not MININET_AVAILABLE:
            raise RuntimeError(
                "Mininet is not available in this environment. Install mininet to run the full network test."
            )

        # Create topology
        topo = ZenithTestTopology(num_hosts_per_edge=20, num_edge_switches=5)

        # Create network
        net = Mininet(
            topo=topo,
            controller=Controller,
            link=TCLink,
            autoStaticArp=True
        )
        
        net.start()
        
        logger.info(f"Network started with {topo.num_hosts} hosts")
        dumpNodeConnections(net.hosts)
        
        # Get host lists
        all_hosts = net.hosts
        attacker_hosts = random.sample(all_hosts, 5)
        target_hosts = random.sample([h for h in all_hosts if h not in attacker_hosts], 5)
        ddos_target = all_hosts[-1]
        
        try:
            # Run test scenario
            total_packets = 0
            start_time = time.time()
            
            # Normal traffic (continuous)
            normal_thread = threading.Thread(
                target=TrafficGenerator.generate_normal_traffic,
                args=(all_hosts, duration_minutes * 60)
            )
            normal_thread.daemon = True
            normal_thread.start()
            
            # Port scan attack
            time.sleep(10)
            for attacker in attacker_hosts[:2]:
                attack_packets = TrafficGenerator.generate_port_scan_attack(
                    attacker, target_hosts, duration_sec=30
                )
                total_packets += attack_packets
            
            # DDoS attack
            time.sleep(10)
            attack_packets = TrafficGenerator.generate_ddos_attack(
                attacker_hosts, ddos_target, duration_sec=30
            )
            total_packets += attack_packets
            
            # Brute-force attack
            time.sleep(10)
            attack_packets = TrafficGenerator.generate_brute_force_attack(
                attacker_hosts[0], target_hosts[0], duration_sec=30
            )
            total_packets += attack_packets
            
            # Monitor and wait
            elapsed = time.time() - start_time
            logger.info(f"Test scenario completed in {elapsed:.1f} seconds")
            logger.info(f"Total packets exchanged: {total_packets}")
            logger.info(f"Throughput: {total_packets / elapsed:.1f} pps")
            
        finally:
            net.stop()
            logger.info("Network stopped")
    
    @staticmethod
    def run_interactive_cli():
        """Run Mininet with interactive CLI for manual testing."""
        logging.basicConfig(level=logging.INFO)
        
        topo = ZenithTestTopology(num_hosts_per_edge=20, num_edge_switches=5)
        net = Mininet(
            topo=topo,
            controller=Controller,
            link=TCLink,
            autoStaticArp=True
        )
        
        net.start()
        
        logger.info(f"Network started. Type 'help' for commands")
        logger.info(f"Example: h0 ping h1")
        
        CLI(net)
        
        net.stop()


if __name__ == '__main__':
    import sys
    
    # Run full test scenario
    if len(sys.argv) > 1 and sys.argv[1] == '--cli':
        # Interactive mode
        ZenithNetworkTest.run_interactive_cli()
    else:
        # Automated test
        duration = int(sys.argv[1]) if len(sys.argv) > 1 else 5
        ZenithNetworkTest.run_full_test_scenario(duration_minutes=duration)
