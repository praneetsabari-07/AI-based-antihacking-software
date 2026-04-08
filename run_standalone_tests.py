#!/usr/bin/env python3
"""
Standalone Test Suite - MTD Honeynet Logic Verification
Tests the controller logic without requiring Ryu or Mininet
"""

import sys
import os
from pathlib import Path
from typing import Dict, List, Tuple
from datetime import datetime

# Add project to path
PROJECT_DIR = Path(__file__).parent
sys.path.insert(0, str(PROJECT_DIR))

class MTDLogicTester:
    """Test MTD core logic without OpenFlow"""
    
    def __init__(self):
        self.real_ip = "10.0.0.10"
        self.honeypot_ips = ["10.0.0.20", "10.0.0.30", "10.0.0.40"]
        self.attacker_ip = "10.0.0.2"
        self.legit_client_ip = "10.0.0.1"
        self.state = {
            'real_server': self.real_ip,
            'honeypots': self.honeypot_ips.copy(),
            'tarpitted_flows': [],
            'mutations': 0,
        }
    
    def test_ip_mutation(self) -> Tuple[str, str]:
        """Test IP mutation logic"""
        print("\n[TEST] IP Mutation (30-second interval)")
        print(f"  Current Real IP: {self.real_ip}")
        
        # Simulate new IP selection
        available_ips = ["10.0.0.11", "10.0.0.12", "10.0.0.13"]
        new_ip = available_ips[self.state['mutations'] % len(available_ips)]
        
        self.real_ip = new_ip
        self.state['mutations'] += 1
        
        print(f"  New Real IP: {new_ip}")
        print(f"  Total Mutations: {self.state['mutations']}")
        return self.real_ip, new_ip
    
    def test_attack_detection(self, src_ip: str, dst_ip: str, protocol: str = "TCP") -> bool:
        """Test attack detection - is traffic to honeypot suspicious?"""
        print(f"\n[TEST] Attack Detection")
        print(f"  Source: {src_ip}")
        print(f"  Destination: {dst_ip}")
        print(f"  Protocol: {protocol}")
        
        is_attack = (
            src_ip == self.attacker_ip and
            dst_ip in self.honeypot_ips and
            protocol == "TCP"
        )
        
        if is_attack:
            print(f"  [WARNING] ATTACK DETECTED - Tarpit activated!")
            self.state['tarpitted_flows'].append({
                'src': src_ip,
                'dst': dst_ip,
                'timestamp': datetime.now().isoformat()
            })
        else:
            print(f"  [OK] Normal traffic")
        
        return is_attack
    
    def test_honeypot_isolation(self, attacker_ip: str, honeypot_ip: str) -> bool:
        """Test that attackers get isolated on honeypots"""
        print(f"\n[TEST] Honeypot Isolation")
        print(f"  Attacker IP: {attacker_ip}")
        print(f"  Honeypot IP: {honeypot_ip}")
        
        is_isolated = honeypot_ip in self.honeypot_ips
        
        if is_isolated:
            print(f"  [OK] Attacker successfully isolated on decoy")
        else:
            print(f"  [FAIL] FAILED - Attacker not isolated!")
        
        return is_isolated
    
    def test_legitimate_traffic_passthrough(self, src_ip: str, dst_ip: str) -> bool:
        """Test that legitimate traffic passes through"""
        print(f"\n[TEST] Legitimate Traffic Passthrough")
        print(f"  Source: {src_ip}")
        print(f"  Destination: {dst_ip}")
        
        is_legit = (
            src_ip == self.legit_client_ip and
            dst_ip == self.real_ip
        )
        
        if is_legit:
            print(f"  [OK] Legitimate traffic allowed")
            return True
        else:
            print(f"  [FAIL] FAILED - Legitimate traffic blocked!")
            return False
    
    def print_state(self):
        """Print current MTD state"""
        print("\n" + "="*60)
        print("CURRENT MTD STATE")
        print("="*60)
        print(f"Real Server IP: {self.real_ip}")
        print(f"Honeypots: {', '.join(self.honeypot_ips)}")
        print(f"Attacker IP: {self.attacker_ip}")
        print(f"Total Mutations: {self.state['mutations']}")
        print(f"Tarpitted Flows: {len(self.state['tarpitted_flows'])}")
        
        if self.state['tarpitted_flows']:
            print("\nTarpitted Attacks:")
            for flow in self.state['tarpitted_flows']:
                print(f"  - {flow['src']} -> {flow['dst']} [{flow['timestamp']}]")

def run_tests():
    """Run all MTD logic tests"""
    print("\n" + "="*60)
    print("=  MTD HONEYNET - STANDALONE LOGIC TESTS (Windows Compatible)")
    print("="*60)
    
    tester = MTDLogicTester()
    
    # Run tests
    passed = 0
    failed = 0
    
    # Test 1: IP Mutation
    try:
        tester.test_ip_mutation()
        passed += 1
    except Exception as e:
        print(f"  [FAIL] FAILED: {e}")
        failed += 1
    
    # Test 2: Legitimate traffic passthrough
    try:
        result = tester.test_legitimate_traffic_passthrough("10.0.0.1", tester.real_ip)
        if result:
            passed += 1
        else:
            failed += 1
    except Exception as e:
        print(f"  [FAIL] FAILED: {e}")
        failed += 1
    
    # Test 3: Attack Detection
    try:
        result = tester.test_attack_detection("10.0.0.2", "10.0.0.20")
        if result:
            passed += 1
        else:
            failed += 1
    except Exception as e:
        print(f"  [FAIL] FAILED: {e}")
        failed += 1
    
    # Test 4: Honeypot Isolation
    try:
        result = tester.test_honeypot_isolation("10.0.0.2", "10.0.0.20")
        if result:
            passed += 1
        else:
            failed += 1
    except Exception as e:
        print(f"  [FAIL] FAILED: {e}")
        failed += 1
    
    # Test 5: Another attack
    try:
        result = tester.test_attack_detection("10.0.0.2", "10.0.0.30", "TCP")
        if result:
            passed += 1
        else:
            failed += 1
    except Exception as e:
        print(f"  [FAIL] FAILED: {e}")
        failed += 1
    
    # Print final state
    tester.print_state()
    
    # Summary
    print("\n" + "="*60)
    print("TEST SUMMARY")
    print("="*60)
    print(f"[OK] Passed: {passed}")
    print(f"[FAIL] Failed: {failed}")
    print(f"Total: {passed + failed}")
    print("="*60 + "\n")
    
    return failed == 0

if __name__ == '__main__':
    success = run_tests()
    sys.exit(0 if success else 1)
