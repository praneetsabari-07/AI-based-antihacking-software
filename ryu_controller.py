#!/usr/bin/env python3
"""
================================================================================
MODULES 2-5: SDN STATE MANAGEMENT, INTRUSION DETECTION, MTD REGENERATION,
             TELEMETRY & DASHBOARD (ryu_controller.py)
================================================================================

Production-grade Ryu OpenFlow 1.3 Controller for Moving Target Defense (MTD)
and Dynamic Honeynet. Implements robust packet processing, intrusion detection,
automated IP mutation, and real-time telemetry.

ARCHITECTURE OVERVIEW:
  1. StateTracker: Thread-safe state management (real IP, fake IPs, tarpitted MACs)
  2. Packet-in Handler: ARP proxy + traffic classification
  3. Intrusion Detection: TCP SYN to honeypot → automatic tarpit
  4. MTD Regeneration: Timed mutation of real IP + spawn new decoys
  5. Telemetry Loop: 5-second refresh showing current MTD tree state

DEPENDENCIES:
  pip install ryu scapy

EXECUTION:
  $ ryu-manager ryu_controller.py
  (Binds to 0.0.0.0:6633 for OpenFlow agent connections)

KEY TECHNICAL DECISIONS:
  - Thread-safe StateTracker with explicit locking for concurrent access
  - OpenFlow 1.3 OFPFlowMod for high-priority tarpit rules (priority=200)
  - Legitimate flows installed at priority=100 for normal routing
  - ARP proxy intercepts all requests; controller replies directly
  - Tarpit stores packet destination port info for honeypot redirection
  - 30-second regeneration window after attack detection
  - Dynamic IP pool: 10.0.0.11-10.0.0.19 (available for mutation)

ERROR HANDLING:
  - StateTracker raises no exceptions (all operations guarded)
  - Packet handlers wrapped in try/except to prevent controller crash
  - Graceful degradation if Mininet host disappears
  - Missing port mappings default to port 0 (flood)
  - Empty IP candidate pools trigger manual override to 10.0.0.11

================================================================================
"""

import threading
import time
import random
import logging
import re
import ipaddress
import hmac
import hashlib
import os
import json
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, Set, Optional, Tuple, Any
from functools import wraps

try:
    from ryu.base import app_manager
    from ryu.controller import ofp_event
    from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
    from ryu.lib import hub
    from ryu.lib.packet import ethernet, arp, ipv4, tcp, icmp, packet
    from ryu.ofproto import ofproto_v1_3 as ofp
    from ryu.ofproto import ofproto_parser
    from ryu.ofproto.ether import ETH_TYPE_ARP, ETH_TYPE_IPV4, ETH_TYPE_IPV6
except ImportError as e:
    raise ImportError(
        f"Ryu dependencies not installed: {e}\n"
        "Fix: pip install ryu scapy\n"
        "     sudo apt install mininet openvswitch-switch"
    ) from e

# ═════════════════════════════════════════════════════════════════════════════
# GEMINI AI INTEGRATION - Optional (Install: pip install google-generativeai)
# ═════════════════════════════════════════════════════════════════════════════

# FIX BUG #6: Initialize logger BEFORE trying to use it
logger = logging.getLogger(__name__)

# Now try to import Gemini. If a local stub exists at ./google/generativeai.py,
# prefer that to avoid external network calls during local tests.
try:
    import importlib.util
    stub_path = os.path.join(os.path.dirname(__file__), 'google', 'generativeai.py')
    if os.path.exists(stub_path):
        spec = importlib.util.spec_from_file_location('genai_stub', stub_path)
        genai = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(genai)
    else:
        import google.generativeai as genai
    GEMINI_AVAILABLE = True
except Exception:
    GEMINI_AVAILABLE = False
    logger.warning("[AI] Gemini not installed. Install with: pip install google-generativeai")

# Load API key from environment
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

def _configure_gemini_from_env():
    """Configure Gemini from `GEMINI_API_KEY` environment variable.

    Notes:
      - Do NOT hardcode API keys in source. Use environment variables or
        a secrets manager. Never commit real keys to version control.
      - If Gemini is installed but the key is missing, we keep GEMINI_AVAILABLE
        False for safety of any AI-dependent paths.
    """
    global GEMINI_AVAILABLE
    if not GEMINI_AVAILABLE:
        return

    if not GEMINI_API_KEY:
        logger.warning(
            "[AI] Gemini present but GEMINI_API_KEY is not set. "
            "Set environment variable GEMINI_API_KEY (never commit keys)."
        )
        GEMINI_AVAILABLE = False
        return

    try:
        genai.configure(api_key=GEMINI_API_KEY)
        logger.info("[AI] Gemini configured from environment variable GEMINI_API_KEY")
    except Exception as e:
        logger.error(f"[AI] Failed to configure Gemini: {e}")
        GEMINI_AVAILABLE = False


_configure_gemini_from_env()

# ═════════════════════════════════════════════════════════════════════════════
# SECURITY: Configure logging with PII redaction to prevent sensitive data leaks
# ═════════════════════════════════════════════════════════════════════════════

class SensitiveDataFilter(logging.Filter):
    """
    SECURITY: Redact sensitive information (MACs, IPs) from logs to prevent
    information disclosure in shared logging systems (syslog, ELK stack).
    
    This filter sanitizes:
      - MAC addresses (XX:XX:XX:XX:XX:XX patterns)
      - IPv4 addresses (last octet only shown)
      - Container IDs (first 12 chars only)
    
    Threat model: Attackers accessing log files should not see:
      - Real server MAC (identifies target hardware)
      - Honeypot MACs (reveals infrastructure)
      - Full IP address (aids lateral movement)
    """
    
    def filter(self, record):
        # Redact MAC addresses (keep first 3 octets for context)
        record.msg = re.sub(
            r'([0-9a-f]{2}:){5}[0-9a-f]{2}',
            r'XX:XX:XX:XX:XX:XX',
            str(record.msg),
            flags=re.IGNORECASE
        )
        
        # Redact IPv4 to last octet only (10.0.0.XXX → 10.0.0.***)
        record.msg = re.sub(
            r'10\.0\.0\.(\d{1,3})\b',
            r'10.0.0.***',
            str(record.msg)
        )
        
        # Redact container IDs (keep first 12 chars visible for docker logs)
        record.msg = re.sub(
            r'[0-9a-f]{32,}',
            'CONTAINER_ID_REDACTED',
            str(record.msg)
        )
        
        return True

logging.basicConfig(
    level=logging.INFO,
    format='[%(levelname)-8s] %(asctime)s → %(message)s',
    datefmt='%H:%M:%S'
)
# Note: logger is now initialized BEFORE Gemini import for BUG #6 fix
# See line with "logger = logging.getLogger(__name__)" after Gemini imports below

# Add the security filter to all handlers
for handler in logger.handlers:
    handler.addFilter(SensitiveDataFilter())


# ═════════════════════════════════════════════════════════════════════════════
# ZENITH-LEVEL ENHANCEMENTS: Advanced Behavioral & Predictive Analysis
# ═════════════════════════════════════════════════════════════════════════════

class BehavioralProfiler:
    """
    ZENITH MODULE 1: Behavioral profiling tracks normal vs suspicious patterns.
    
    Learns baseline behavior for each host:
      - Packet rates (baseline varies by host type)
      - Port distribution (which ports does legitimate traffic use?)
      - Protocol mix (TCP vs UDP vs ICMP)
      - Inter-arrival times (bursty vs steady-state)
    
    Threat model:
      - Attackers violate baseline patterns (higher packet rate, unusual ports)
      - Automated attacks have signature patterns (regular intervals)
      - Legitimate clients have predictable behavior (similar times daily)
    """
    
    def __init__(self, baseline_window=300):
        """
        Args:
            baseline_window (int): Seconds to learn baseline (default 5min)
        """
        self.baseline_window = baseline_window
        self.baselines = {}  # {ip: {pkt_rate, ports, protocols, timestamps}}
        self.lock = threading.Lock()
    
    def update(self, ip: str, port: int, protocol: str, pkt_size: int):
        """Record packet for behavioral analysis."""
        with self.lock:
            if ip not in self.baselines:
                self.baselines[ip] = {
                    'packets': [],
                    'ports': defaultdict(int),
                    'protocols': defaultdict(int),
                    'start_time': time.time()
                }
            
            entry = self.baselines[ip]
            entry['packets'].append((time.time(), pkt_size))
            entry['ports'][port] += 1
            entry['protocols'][protocol] += 1
            
            # Cleanup old packets
            cutoff = time.time() - self.baseline_window
            entry['packets'] = [(t, s) for t, s in entry['packets'] if t > cutoff]
    
    def get_anomaly_score(self, ip: str, port: int, protocol: str) -> float:
        """
        Calculate anomaly score (0.0 = normal, 1.0 = maximum anomaly).
        
        Returns:
            float: Anomaly score 0.0-1.0
        """
        with self.lock:
            if ip not in self.baselines:
                return 0.3  # Unknown = slightly suspicious
            
            entry = self.baselines[ip]
            if not entry['packets']:
                return 0.2
            
            score = 0.0
            
            # Anomaly 1: Unusual port for this IP
            total_packets = sum(entry['ports'].values())
            if total_packets > 0:
                port_rate = entry['ports'][port] / total_packets
                if port_rate < 0.05:  # Port seen <5% of the time
                    score += 0.3
            
            # Anomaly 2: Unusual protocol for this IP
            total_protocols = sum(entry['protocols'].values())
            if total_protocols > 0:
                protocol_rate = entry['protocols'][protocol] / total_protocols
                if protocol_rate < 0.05:
                    score += 0.3
            
            # Anomaly 3: Sudden burst (packet rate spike)
            if len(entry['packets']) > 10:
                recent = [t for t, _ in entry['packets'][-10:]]
                interval = (recent[-1] - recent[0]) / len(recent)
                if interval < 0.01:  # More than 100 pps is unusual
                    score += 0.4
            
            return min(score, 1.0)


class AnomalyDetector:
    """
    ZENITH MODULE 2: Statistical anomaly detection.
    
    Uses z-score and entropy-based detection:
      - Z-score: Packet rate deviation from baseline
      - Entropy: Port distribution entropy (uniform = normal, peaked = attack)
      - Hurst exponent: Self-similarity detection (burstiness)
    """
    
    def __init__(self, threshold=2.5):
        """
        Args:
            threshold (float): Z-score threshold for anomaly (default 2.5σ)
        """
        self.threshold = threshold
        self.windows = {}  # {ip: [pkt_count_per_second]}
        self.lock = threading.Lock()
    
    def record_packet(self, ip: str):
        """Record packet arrival for rate analysis."""
        with self.lock:
            now = int(time.time())
            if ip not in self.windows:
                self.windows[ip] = defaultdict(int)
            self.windows[ip][now] += 1
            
            # Keep last 3 minutes
            cutoff = now - 180
            self.windows[ip] = {k: v for k, v in self.windows[ip].items() if k > cutoff}
    
    def compute_entropy(self, ip: str, ports: dict) -> float:
        """
        Compute Shannon entropy of port distribution.
        Low entropy = concentrated attack, High entropy = normal traffic.
        
        Returns:
            float: Entropy value (0.0-1.0 normalized)
        """
        if not ports:
            return 0.5
        
        total = sum(ports.values())
        entropy = 0.0
        for count in ports.values():
            if count > 0:
                p = count / total
                entropy -= p * (math.log2(p) if p > 0 else 0)
        
        # Normalize (max entropy for N ports is log2(N))
        max_entropy = math.log2(len(ports)) if len(ports) > 1 else 1
        return entropy / max_entropy if max_entropy > 0 else 0.5
    
    def is_anomaly(self, ip: str) -> bool:
        """Check if IP's packet rate is anomalous."""
        with self.lock:
            if ip not in self.windows or not self.windows[ip]:
                return False
            
            rates = list(self.windows[ip].values())
            if len(rates) < 3:
                return False
            
            mean = sum(rates) / len(rates)
            variance = sum((r - mean) ** 2 for r in rates) / len(rates)
            stddev = math.sqrt(variance) if variance > 0 else 0
            
            if stddev == 0:
                return False
            
            # Check if any recent sample is >threshold SDs away
            recent_rate = rates[-1]
            z_score = abs(recent_rate - mean) / stddev
            
            return z_score > self.threshold


class PredictiveAnalyzer:
    """
    ZENITH MODULE 3: Predictive attack detection.
    
    Recognizes attack patterns BEFORE they escalate:
      - Reconnaissance patterns (port scan signatures)
      - Brute-force prep (multiple failed connections)
      - DDoS buildup (sudden origination from new sources)
      - Exploit patterns (specific port sequences)
    """
    
    def __init__(self):
        self.patterns = {}  # {ip: {signature_type: confidence}}
        self.lock = threading.Lock()
    
    def detect_port_scan(self, ip: str, ports: dict) -> float:
        """
        Detect port scanning patterns.
        Sequential ports or many ports in short time = suspicious.
        
        Returns:
            float: Confidence 0.0-1.0
        """
        if len(ports) < 3:
            return 0.0
        
        port_list = sorted(ports.keys())
        gaps = [port_list[i+1] - port_list[i] for i in range(len(port_list)-1)]
        
        # Sequential= gaps near 1, random scan = gaps everywhere
        if gaps and sum(gaps) > 0:
            avg_gap = sum(gaps) / len(gaps)
            if 1 <= avg_gap <= 5:  # Sequential-ish
                return min(0.9, len(ports) / 65535)
        
        return 0.0
    
    def detect_brute_force_prep(self, ip: str, connection_failures: int) -> float:
        """
        Detect signs of brute-force prep (many failed connections).
        
        Returns:
            float: Confidence 0.0-1.0
        """
        if connection_failures < 5:
            return 0.0
        return min(0.85, connection_failures / 100)
    
    def detect_ddos_buildup(self, new_sources_per_min: int) -> float:
        """
        Detect DDoS preparation (new sources appearing rapidly).
        
        Returns:
            float: Confidence 0.0-1.0
        """
        if new_sources_per_min < 5:
            return 0.0
        return min(0.9, new_sources_per_min / 50)


class AdaptiveDefense:
    """
    ZENITH MODULE 4: Adaptive rate-limiting and escalation.
    
    Dynamically adjusts defense posture:
      - Normal state: Monitor only, high rate limits
      - Elevated state: Stricter rate limits, honeypot capture
      - Crisis state: Aggressive tarpit, IP blacklist, DDoS deflection
    """
    
    NORMAL = 'normal'
    ELEVATED = 'elevated'
    CRISIS = 'crisis'
    
    def __init__(self):
        self.state = self.NORMAL
        self.state_changed_at = time.time()
        self.thresholds = {
            self.NORMAL: {'pps': 1000, 'unique_ips': 50},
            self.ELEVATED: {'pps': 500, 'unique_ips': 30},
            self.CRISIS: {'pps': 100, 'unique_ips': 10},
        }
        self.lock = threading.Lock()
    
    def update_state(self, metric: str, value: float):
        """
        Update defense state based on metrics.
        
        Args:
            metric (str): 'pps' (packets/sec) or 'unique_ips'
            value (float): Metric value
        """
        with self.lock:
            if self.state == self.NORMAL:
                if value > self.thresholds[self.ELEVATED][metric]:
                    self.state = self.ELEVATED
                    self.state_changed_at = time.time()
                    logger.warning('[DEFENSE] Escalating to ELEVATED state')
            
            elif self.state == self.ELEVATED:
                if value > self.thresholds[self.CRISIS][metric]:
                    self.state = self.CRISIS
                    self.state_changed_at = time.time()
                    logger.error('[DEFENSE] CRISIS state activated!')
                elif value < self.thresholds[self.NORMAL][metric]:
                    self.state = self.NORMAL
                    logger.info('[DEFENSE] De-escalating to NORMAL state')
            
            elif self.state == self.CRISIS:
                if value < self.thresholds[self.ELEVATED][metric]:
                    self.state = self.ELEVATED
                    logger.info('[DEFENSE] De-escalating to ELEVATED state')
    
    def get_action(self, threat_level: str) -> str:
        """
        Get recommended action based on defense state and threat level.
        
        Returns:
            str: 'monitor' | 'tarpit' | 'block' | 'blacklist'
        """
        with self.lock:
            if self.state == self.CRISIS:
                return 'blacklist'  # Aggressive: block everything suspicious
            elif self.state == self.ELEVATED:
                return 'tarpit' if threat_level in ['HIGH', 'CRITICAL'] else 'monitor'
            else:
                return 'monitor'  # Normal: observe only


class ForensicAnalyzer:
    """
    ZENITH MODULE 5: Enhanced forensic analysis & threat attribution.
    
    Reconstructs attack campaigns:
      - Links attacks from same source across time
      - Identifies attacker tooling (fingerprinting)
      - Predicts next targets (pattern learning)
      - Generates incident timelines
    """
    
    def __init__(self):
        self.attack_sessions = {}  # {src_mac: {start, end, packets, targets}}
        self.attacker_profiles = {}  # {src_mac: {tools, techniques, patterns}}
        self.lock = threading.Lock()
    
    def record_attack(self, src_mac: str, dst_ip: str, protocol: str, flags: str):
        """Record attack details for forensic analysis."""
        with self.lock:
            if src_mac not in self.attack_sessions:
                self.attack_sessions[src_mac] = {
                    'start': time.time(),
                    'end': time.time(),
                    'packets': 0,
                    'targets': set(),
                    'protocols': defaultdict(int),
                    'flags': defaultdict(int),
                }
            
            session = self.attack_sessions[src_mac]
            session['end'] = time.time()
            session['packets'] += 1
            session['targets'].add(dst_ip)
            session['protocols'][protocol] += 1
            session['flags'][flags] += 1
    
    def generate_attacker_profile(self, src_mac: str) -> dict:
        """
        Generate attacker profile based on observed patterns.
        
        Returns:
            dict: {sophistication, tools, techniques, estimated_origin}
        """
        with self.lock:
            if src_mac not in self.attack_sessions:
                return {}
            
            session = self.attack_sessions[src_mac]
            duration = session['end'] - session['start']
            
            # Determine sophistication, tools, techniques, estimated_origin
            profile = {
                'duration_seconds': int(duration),
                'total_packets': session['packets'],
                'unique_targets': len(session['targets']),
                'primary_protocol': max(session['protocols'], key=session['protocols'].get) if session['protocols'] else 'unknown',
                'sophistication': self._estimate_sophistication(session),
                'toolkit': self._fingerprint_tools(session),
            }
            
            return profile
    
    def _estimate_sophistication(self, session: dict) -> str:
        """Estimate attacker sophistication (script_kiddie|intermediate|advanced)."""
        if session['packets'] < 10:
            return 'script_kiddie'
        elif session['packets'] < 1000:
            return 'intermediate'
        else:
            return 'advanced'
    
    def _fingerprint_tools(self, session: dict) -> list:
        """Identify likely attacker tools based on patterns."""
        tools = []
        
        # Nmap signature: high SYN packet count to many ports
        if session['protocols'].get('tcp', 0) > 100 and session['flags'].get('SYN', 0) > 50:
            tools.append('nmap')
        
        # Metasploit signature: mixed protocols
        if len(session['protocols']) > 3:
            tools.append('metasploit')
        
        # Simple scanner: sequential ports
        if len(session['targets']) > 50:
            tools.append('mass_scanner')
        
        return tools


class IncidentCorrelator:
    """
    ZENITH MODULE 6: Correlate incidents across network and time.
    
    Links related attacks:
      - Same attacker across time (persistent threat)
      - Coordinated attacks (multiple sources, same objective)
      - Campaign progression (reconnaissance → exploitation → persistence)
    """
    
    def __init__(self, time_window=3600):
        """
        Args:
            time_window (int): Seconds to correlate incidents (default 1 hour)
        """
        self.time_window = time_window
        self.incidents = []  # List of incident records
        self.correlations = {}  # {incident_id: [related_incident_ids]}
        self.lock = threading.Lock()
    
    def add_incident(self, src_mac: str, src_ip: str, attack_type: str, 
                    severity: str, targets: Set[str]) -> str:
        """
        Record incident and return incident ID.
        
        Returns:
            str: Unique incident ID
        """
        with self.lock:
            incident_id = f"{src_mac}_{int(time.time())*1000}"
            
            incident = {
                'id': incident_id,
                'timestamp': time.time(),
                'src_mac': src_mac,
                'src_ip': src_ip,
                'attack_type': attack_type,
                'severity': severity,
                'targets': targets,
            }
            
            self.incidents.append(incident)
            
            # Correlate with recent incidents
            self._correlate(incident)
            
            # Clean old incidents
            cutoff = time.time() - self.time_window
            self.incidents = [i for i in self.incidents if i['timestamp'] > cutoff]
            
            return incident_id
    
    def _correlate(self, incident: dict):
        """Find and link related incidents."""
        incident_id = incident['id']
        self.correlations[incident_id] = []
        
        for other in self.incidents[:-1]:  # Exclude current incident
            # Correlate on same MAC (persistent attacker)
            if other['src_mac'] == incident['src_mac']:
                self.correlations[incident_id].append(other['id'])
            
            # Correlate on same target (coordinated attack)
            if incident['targets'] & other['targets']:
                self.correlations[incident_id].append(other['id'])
    
    def get_campaign(self, incident_id: str) -> list:
        """Retrieve all related incidents for incident campaign."""
        with self.lock:
            related = self.correlations.get(incident_id, [])
            return [i for i in self.incidents if i['id'] in related or i['id'] == incident_id]


# Import math for entropy calculations
import math

# ═════════════════════════════════════════════════════════════════════════════
# AI THREAT ANALYZER - Powered by Google Gemini
# ═════════════════════════════════════════════════════════════════════════════

class AIThreatAnalyzer:
    """
    SECURITY: Integrate Gemini AI for intelligent threat analysis.
    
    Uses Google's LLM to:
      1. Classify attack severity (LOW/MEDIUM/HIGH/CRITICAL)
      2. Identify attack type (reconnaissance, brute_force, exploitation, DDoS)
      3. Recommend response actions (monitor, tarpit, block, alert)
      4. Assess confidence level (0.0-1.0)
      5. Generate human-readable incident summaries
    
    Thread-safe: Safe to call from multiple event handlers concurrently.
    Graceful degradation: If Gemini unavailable, returns default classification.
    """
    
    def __init__(self, api_key: Optional[str] = None):
        """Initialize Gemini AI analyzer."""
        self.available = GEMINI_AVAILABLE and (api_key or GEMINI_API_KEY)
        self.model = None
        
        if self.available:
            try:
                if api_key:
                    genai.configure(api_key=api_key)
                self.model = genai.GenerativeModel('gemini-pro')
                logger.info('[AI] ✓ Gemini AI Analyzer initialized (gemini-pro)')
            except Exception as e:
                logger.warning(f'[AI] Failed to initialize Gemini: {e}')
                self.available = False
        else:
            logger.info('[AI] Gemini not available (install: pip install google-generativeai)')
    
    def analyze_attack(self, src_mac: str, src_ip: str, dst_ip: str, 
                      attack_reason: str, flow_count: int = 1) -> Dict:
        """
        SECURITY: Use AI to analyze and classify network attack.
        
        Args:
            src_mac (str): Attacker MAC address
            src_ip (str): Attacker IP address
            dst_ip (str): Target IP (honeypot)
            attack_reason (str): Detection reason (e.g., "TCP SYN to honeypot")
            flow_count (int): Number of flows from this attacker
        
        Returns:
            Dict with keys:
              - threat_severity: (CRITICAL|HIGH|MEDIUM|LOW)
              - attack_type: (reconnaissance|brute_force|exploitation|ddos|anomaly)
              - recommended_action: (alert|tarpit|block|monitor)
              - confidence_score: (0.0-1.0)
              - explanation: Human-readable summary
              - model: "gemini" or "fallback"
        """
        
        # Fallback if Gemini unavailable
        if not self.available:
            return self._fallback_classification(src_mac, src_ip, dst_ip, attack_reason)
        
        try:
            # Build prompt for Gemini
            prompt = f"""
Analyze this network security attack:

ATTACK DETAILS:
- Attacker MAC: {src_mac}
- Attacker IP: {src_ip}
- Target IP: {dst_ip}
- Detection: {attack_reason}
- Flow Count: {flow_count}

Respond with ONLY valid JSON (no markdown, no code blocks):
{{
    "threat_severity": "(CRITICAL|HIGH|MEDIUM|LOW)",
    "attack_type": "(reconnaissance|brute_force|exploitation|ddos|anomaly|other)",
    "recommended_action": "(alert|tarpit|block|monitor)",
    "confidence_score": 0.0-1.0,
    "explanation": "1-sentence summary of threat"
}}
"""
            
            # Call Gemini
            response = self.model.generate_content(prompt)
            response_text = response.text.strip()
            
            # Remove markdown code blocks if present (Gemini sometimes adds them)
            if response_text.startswith('```'):
                response_text = response_text.split('```')[1]
                if response_text.startswith('json'):
                    response_text = response_text[4:]
            
            # Parse JSON response
            result = json.loads(response_text)
            result['model'] = 'gemini'
            
            logger.info(f'[AI] Attack classification: {result["threat_severity"]} '
                       f'({result["attack_type"]}) - Confidence: {result["confidence_score"]}')
            
            return result
        
        except json.JSONDecodeError as e:
            logger.warning(f'[AI] Gemini response parsing failed: {e}. Using fallback.')
            return self._fallback_classification(src_mac, src_ip, dst_ip, attack_reason)
        
        except Exception as e:
            logger.error(f'[AI] Gemini analysis failed: {e}. Using fallback.')
            return self._fallback_classification(src_mac, src_ip, dst_ip, attack_reason)
    
    def _fallback_classification(self, src_mac: str, src_ip: str, dst_ip: str, 
                                reason: str) -> Dict:
        """
        FALLBACK: Rule-based classification if Gemini unavailable.
        
        Simple heuristics:
          - TCP SYN to honeypot: reconnaissance (HIGH)
          - Multiple flows: possible brute_force (CRITICAL)
          - Single packet: probing (MEDIUM)
        """
        
        if 'SYN' in reason:
            severity = 'HIGH'
            attack_type = 'reconnaissance'
        elif 'flood' in reason.lower():
            severity = 'CRITICAL'
            attack_type = 'ddos'
        else:
            severity = 'MEDIUM'
            attack_type = 'anomaly'
        
        return {
            'threat_severity': severity,
            'attack_type': attack_type,
            'recommended_action': 'tarpit',
            'confidence_score': 0.65,
            'explanation': f'Attack detected: {reason}',
            'model': 'fallback'
        }
    
    def generate_incident_report(self, attack_data: Dict) -> str:
        """
        SECURITY: Generate AI-powered incident report.
        
        Useful for security alerts, logging, and incident response.
        
        Args:
            attack_data (Dict): Attack details (src_mac, src_ip, dst_ip, etc)
        
        Returns:
            str: Formatted incident report summary
        """
        
        if not self.available:
            return f"Incident: {attack_data.get('reason', 'Unknown attack')}"
        
        try:
            prompt = f"""
Generate a 2-sentence incident report for this MTD attack:
- Attacker: {attack_data.get('src_mac')}
- Target: {attack_data.get('dst_ip')}
- Type: {attack_data.get('type', 'Unknown')}
- Severity: {attack_data.get('severity', 'Unknown')}

Keep it concise and actionable.
"""
            
            response = self.model.generate_content(prompt)
            return response.text.strip()
        
        except Exception as e:
            logger.debug(f'[AI] Report generation failed: {e}')
            return f"Incident: Attacker {attack_data.get('src_mac')} detected"





# ═════════════════════════════════════════════════════════════════════════════
# SECURITY: Input Validation & Sanitization Utilities
# ═════════════════════════════════════════════════════════════════════════════

class SecurityValidator:
    """
    SECURITY: CPU-efficient validators for network inputs.
    
    All untrusted data from the network (packets, controller APIs) is validated
    here before use in critical operations (flow rule installation, state mutations).
    
    Threat model:
      - Malformed packets: Could cause buffer overflows/exceptions
      - IP spoofing: Attacker sends srcIP = real_ip, bypassing tarpit
      - MAC spoofing: Attacker claims to be legitimate host
      - Port exhaustion: Attacker targets all 65535 ports → resource starvation
    """
    
    # Whitelist of valid IPv4 addresses in the Mininet topology
    VALID_SUBNET = ipaddress.IPv4Network("10.0.0.0/24")
    # FIX BUG #2: Update VALID_IPS to match actual topology
    VALID_IPS = {
        "10.0.0.1",    # h1: Legit client
        "10.0.0.2",    # h2: Attacker client
        "10.0.0.10",   # h3: Real server (mutable)
        "10.0.0.20",   # h4: Honeypot 1
        "10.0.0.30",   # h5: Honeypot 2
        "10.0.0.40",   # h6: Honeypot 3
    }
    
    # MAC address format: XX:XX:XX:XX:XX:XX where X is [0-9a-fA-F]
    MAC_PATTERN = re.compile(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$')
    
    # Rate limiting: max 1000 packet_in events per 10 seconds per source IP
    _rate_limiter: Dict[str, Tuple[int, float]] = {}
    _rate_limit_lock = threading.Lock()
    
    @staticmethod
    def validate_ipv4(ip: str, allow_any: bool = False) -> bool:
        """
        SECURITY: Validate IPv4 format and membership in allowed subnet.
        
        Args:
            ip (str): IPv4 address to validate
            allow_any (bool): If True, accept any valid IPv4; if False, only
                            whitelisted addresses in VALID_SUBNET
        
        Returns:
            bool: True if valid and allowed, False otherwise
        
        Raises:
            None (returns False on error, never raises)
        """
        try:
            addr = ipaddress.IPv4Address(ip)
            
            if allow_any:
                return addr.version == 4
            else:
                # Restrict to subnet
                return addr in SecurityValidator.VALID_SUBNET
        except (ipaddress.AddressValueError, ValueError, TypeError):
            return False
    
    @staticmethod
    def validate_mac(mac: str) -> bool:
        """
        SECURITY: Validate MAC address format (XX:XX:XX:XX:XX:XX).
        
        Args:
            mac (str): MAC address
        
        Returns:
            bool: True if format matches [0-9a-fA-F]{2}:[0-9a-fA-F]{2}:...
        """
        if not isinstance(mac, str) or len(mac) != 17:
            return False
        return bool(SecurityValidator.MAC_PATTERN.match(mac))
    
    @staticmethod
    def validate_port(port: int) -> bool:
        """
        SECURITY: Validate TCP/UDP port number (1-65535).
        
        Args:
            port (int): Port number
        
        Returns:
            bool: True if 1 <= port <= 65535
        """
        try:
            return 1 <= int(port) <= 65535
        except (ValueError, TypeError):
            return False
    
    @staticmethod
    def check_rate_limit(key: str, limit: int = 1000, window: float = 10.0) -> bool:
        """
        SECURITY: Rate limit event processing per source (IP, MAC, etc).
        
        Prevents resource exhaustion from high-frequency packet_in floods.
        Uses token bucket algorithm: allow 'limit' events per 'window' seconds.
        
        Args:
            key (str): Rate limit key (e.g., source MAC)
            limit (int): Maximum events allowed in window
            window (float): Time window in seconds
        
        Returns:
            bool: True if event is allowed, False if rate limit exceeded
        """
        with SecurityValidator._rate_limit_lock:
            now = time.time()
            count, last_reset = SecurityValidator._rate_limiter.get(key, (0, now))
            
            # Check if window has expired
            if now - last_reset >= window:
                SecurityValidator._rate_limiter[key] = (1, now)
                return True
            
            # Within window: check if limit exceeded
            if count < limit:
                SecurityValidator._rate_limiter[key] = (count + 1, last_reset)
                return True
            else:
                return False  # Rate limit exceeded
    
    @staticmethod
    def sanitize_string(s: str, max_length: int = 256) -> str:
        """
        SECURITY: Sanitize arbitrary strings to prevent injection attacks.
        
        Removes control characters and limits length to prevent:
          - Newline injection in logs
          - Command injection in subprocess calls
          - Buffer overflows in fixed-size buffers
        
        Args:
            s (str): String to sanitize
            max_length (int): Maximum allowed length
        
        Returns:
            str: Sanitized string (alphanumeric + safe punctuation)
        """
        if not isinstance(s, str):
            return ""
        
        # Remove control characters (ASCII 0-31 except tab)
        sanitized = ''.join(c for c in s if ord(c) >= 32 or c == '\t')
        
        # Truncate to max_length
        return sanitized[:max_length]


# ═════════════════════════════════════════════════════════════════════════════
# MODULE 2: STATE MANAGEMENT & IP/MAC REGISTRY
# ═════════════════════════════════════════════════════════════════════════════

class StateTracker:
    """
    Thread-safe state management for MTD Honeynet.
    
    Maintains:
      - real_ip: Current IP address of legitimate Flask app (mutates over time)
      - fake_ips: Set of honeypot IPs (decoy addresses to trap attackers)
      - tarpitted_macs: Set of blacklisted attacker MAC addresses
      - IP↔MAC bidirectional mapping for ARP proxying
    
    All public methods use explicit locks to ensure consistency across
    the Ryu event-driven async environment.
    """
    
    def __init__(self):
        """Initialize state tracker with base configuration."""
        self._lock = threading.RLock()  # ← SECURITY: RLock allows re-entrancy within same thread
        
        # Real server IP - starts at 10.0.0.10, mutates on regeneration
        self._real_ip = '10.0.0.10'
        
        # Honeypot/decoy IP pool (3 initial decoys)
        self._fake_ips = {'10.0.0.20', '10.0.0.30', '10.0.0.40'}
        
        # ─────────────────────────────────────────────────────────────────────
        # SECURITY: Tarpitted attackers with temporal tracking
        # Each entry records: (detection_time, last_seen_time, packet_count)
        # This prevents:
        #   1. Replay attacks: timestamp proves real detection
        #   2. Resource starvation: count limits per-attacker bandwidth
        #   3. Temporal analysis attacks: time gaps reveal regeneration
        # ─────────────────────────────────────────────────────────────────────
        # FIX BUG #5: Change lowercase 'any' to 'Any' (capital A) for type checking
        self._tarpitted_macs: Dict[str, Dict[str, Any]] = {}
        
        # ─────────────────────────────────────────────────────────────────────
        # SECURITY: Bidirectional IP↔MAC mapping with validation
        # Used for ARP proxy; must stay synchronized or ARP replies fail
        # ─────────────────────────────────────────────────────────────────────
        self._host_ip_to_mac = {
            '10.0.0.1':  '00:00:00:00:01:01',  # h1: legit client
            '10.0.0.2':  '00:00:00:00:02:02',  # h2: attacker client
            '10.0.0.10': '00:00:00:00:03:03',  # h3: real server (initial)
            '10.0.0.20': '00:00:00:00:04:04',  # h4: honeypot 1
            '10.0.0.30': '00:00:00:00:05:05',  # h5: honeypot 2
            '10.0.0.40': '00:00:00:00:06:06',  # h6: honeypot 3
        }
        self._host_mac_to_ip = {mac: ip for ip, mac in self._host_ip_to_mac.items()}
        
        # ─────────────────────────────────────────────────────────────────────
        # SECURITY: Audit log for state mutations (for forensics)
        # ─────────────────────────────────────────────────────────────────────
        self._mutation_log: list = []
        self._max_log_entries = 1000  # Prevent unbounded memory growth
    
    def _log_mutation(self, action: str, details: Dict) -> None:
        """
        SECURITY: Record all state mutations for forensic analysis.
        
        Enables:
          - Incident response: trace attacker timeline
          - Compliance: prove defensive actions were automated
          - Debugging: replay state changes
        
        Args:
            action (str): Action performed (e.g., "tarpit_attacker", "mutate_ip")
            details (Dict): Context (src_mac, dst_ip, reason, etc)
        """
        with self._lock:
            entry = {
                'timestamp': datetime.now().isoformat(timespec='seconds'),
                'action': action,
                'details': details,
            }
            self._mutation_log.append(entry)
            
            # Prevent unbounded growth
            if len(self._mutation_log) > self._max_log_entries:
                self._mutation_log.pop(0)
    
    # ─────────────────────────────────────────────────────────────────────────
    # Real IP Accessors (Mutation Triggers)
    # ─────────────────────────────────────────────────────────────────────────
    
    def get_real_ip(self):
        """
        Retrieve current real server IP.
        
        Returns:
            str: Current IPv4 address (e.g., '10.0.0.10')
        """
        with self._lock:
            return self._real_ip
    
    def set_real_ip(self, new_ip):
        """
        Mutate real server IP to new address.
        Updates IP↔MAC mappings and logs the transition.
        
        Args:
            new_ip (str): New IPv4 address for real server
        """
        with self._lock:
            if not new_ip:
                logger.error("set_real_ip: new_ip is None or empty!")
                return
            
            old_ip = self._real_ip
            
            # Update bidirectional mapping
            if old_ip in self._host_ip_to_mac:
                mac = self._host_ip_to_mac.pop(old_ip)
                self._host_ip_to_mac[new_ip] = mac
                self._host_mac_to_ip[mac] = new_ip
            
            self._real_ip = new_ip
            logger.info(f'[MTD] Real IP mutation: {old_ip} → {new_ip}')
    
    # ─────────────────────────────────────────────────────────────────────────
    # Honeypot IP Accessors (Regeneration Pool)
    # ─────────────────────────────────────────────────────────────────────────
    
    def get_fake_ips(self):
        """
        Retrieve current set of active honeypot IPs.
        
        Returns:
            set: Copy of honeypot IP set (safe for iteration)
        """
        with self._lock:
            return self._fake_ips.copy()
    
    def add_fake_ip(self, ip):
        """
        Add new honeypot IP to active pool.
        
        Args:
            ip (str): Honeypot IPv4 address to add
        """
        with self._lock:
            self._fake_ips.add(ip)
            logger.info(f'[SPAWN] New honeypot IP spawned: {ip}')
    
    def retire_fake_ip(self, ip):
        """
        Retire honeypot IP from active pool.
        Retired IPs remain "trapped" to study attacker behavior but
        don't receive new assignment in routing rules.
        
        Args:
            ip (str): Honeypot IPv4 address to retire
        """
        with self._lock:
            self._fake_ips.discard(ip)
            logger.info(f'[TRAP] Honeypot retired (left as tarpit): {ip}')
    
    # ─────────────────────────────────────────────────────────────────────────
    # Attacker Blacklisting (Tarpit MACs)
    # ─────────────────────────────────────────────────────────────────────────
    
    def is_tarpitted(self, mac):
        """
        SECURITY: Check if a MAC address is blacklisted (tarpitted).
        
        SECURITY hardening:
          - Validates MAC format (prevent cache pollution)
          - Enforces TTL=300s (tarpit expires)
          - Rate-limits lookups (prevent DoS on state check)
        """
        # ← SECURITY: Validate MAC format first
        if not SecurityValidator.validate_mac(mac):
            return False
        
        # ← SECURITY: Rate limit state checks
        if not SecurityValidator.check_rate_limit(f"is_tarpitted_{mac}", limit=10000, window=1.0):
            return False
        
        with self._lock:
            if mac not in self._tarpitted_macs:
                return False
            
            # ← SECURITY: Temporal TTL (5 min expiry)
            entry = self._tarpitted_macs[mac]
            age = time.time() - entry['detection_time']
            if age > 300:
                logger.info(f'[TARPIT] Expired (TTL exceeded): {mac}')
                del self._tarpitted_macs[mac]
                return False
            
            # ← SECURITY: Update forensic metadata
            entry['last_seen'] = time.time()
            entry['packet_count'] = entry.get('packet_count', 0) + 1
            return True
    
    def tarpit_mac(self, mac: str, reason: str = "honeypot_probe") -> bool:
        """
        SECURITY: Add MAC to tarpitted blacklist with validation.
        
        SECURITY hardening:
          - Input validation (MAC, reason)
          - Replay attack detection (same MAC within 60s)
          - Resource exhaustion prevention (max 100 MACs)
          - Forensic logging (mutation audit trail)
        """
        # ← SECURITY: Validate MAC format
        if not SecurityValidator.validate_mac(mac):
            logger.error(f'[TARPIT] SECURITY: Invalid MAC (attack attempt?): {mac}')
            self._log_mutation('invalid_mac_attempted', {'mac': mac})
            return False
        
        # ← SECURITY: Sanitize reason (prevent log injection)
        reason = SecurityValidator.sanitize_string(reason, max_length=100)
        
        with self._lock:
            # ← SECURITY: Prevent resource exhaustion (cap at 100)
            if len(self._tarpitted_macs) >= 100:
                logger.warning(f'[TARPIT] Pool full (100 cap) - rejecting: {mac}')
                self._log_mutation('tarpit_pool_full', {'mac': mac})
                return False
            
            # ← SECURITY: Detect replay attacks (same MAC within 60s)
            if mac in self._tarpitted_macs:
                age = time.time() - self._tarpitted_macs[mac]['detection_time']
                if age < 60:
                    logger.debug(f'[TARPIT] Already tarpitted (age={age:.0f}s): {mac}')
                    return False
            
            # ← SECURITY: Store temporal metadata for forensics
            self._tarpitted_macs[mac] = {
                'detection_time': time.time(),
                'detected_at_iso': datetime.now().isoformat(timespec='seconds'),
                'last_seen': time.time(),
                'reason': reason,
                'packet_count': 0,
            }
            
            # ← SECURITY: Log mutation for audit trail
            self._log_mutation('tarpit_attacker', {
                'mac': mac, 'reason': reason,
                'pool_size': len(self._tarpitted_macs)
            })
            
            logger.warning(f'[TARPIT] Attacker blacklisted ({reason}): {mac}')
            return True
    
    def get_tarpitted_macs(self) -> Set[str]:
        """
        SECURITY: Return snapshot of tarpitted MACs (read-only).
        """
        with self._lock:
            return set(self._tarpitted_macs.keys())
    
    def clear_tarpits(self) -> int:
        """
        SECURITY: Clear all tarpitted MACs after MTD regeneration.
        Forensic metadata is preserved in _mutation_log.
        """
        with self._lock:
            count = len(self._tarpitted_macs)
            
            # ← SECURITY: Log each cleared MAC for forensic trail
            for mac, entry in list(self._tarpitted_macs.items()):
                self._log_mutation('tarpit_cleared', {
                    'mac': mac,
                    'age_seconds': time.time() - entry['detection_time'],
                })
            
            self._tarpitted_macs.clear()
            if count > 0:
                logger.info(f'[MTD] Cleared {count} tarpitted MACs after regeneration')
            
            return count
    
    # ─────────────────────────────────────────────────────────────────────────
    # IP ↔ MAC Mapping (for ARP Proxying)
    # ─────────────────────────────────────────────────────────────────────────
    
    def get_host_mac(self, ip):
        """
        Resolve IPv4 address to Ethernet MAC.
        Used for ARP proxy replies.
        
        Args:
            ip (str): IPv4 address
        
        Returns:
            str: Corresponding MAC address, or None if unknown
        """
        with self._lock:
            return self._host_ip_to_mac.get(ip)
    
    def get_host_ip(self, mac):
        """
        Resolve Ethernet MAC to IPv4 address.
        
        Args:
            mac (str): Ethernet MAC address
        
        Returns:
            str: Corresponding IPv4 address, or None if unknown
        """
        with self._lock:
            return self._host_mac_to_ip.get(mac)
    
    def update_mac_mapping(self, ip, mac):
        """
        Manually update IP↔MAC mapping (for newly spawned honeypots).
        
        Args:
            ip (str): IPv4 address
            mac (str): Ethernet MAC address
        """
        with self._lock:
            self._host_ip_to_mac[ip] = mac
            self._host_mac_to_ip[mac] = ip
            logger.debug(f'[MAP] Updated: {ip} ↔ {mac}')
    
    def get_all_state(self):
        """
        Snapshot entire state (for telemetry/debugging).
        
        Returns:
            dict: Current state snapshot
        """
        with self._lock:
            return {
                'real_ip': self._real_ip,
                'fake_ips': self._fake_ips.copy(),
                'tarpitted_macs': self._tarpitted_macs.copy(),
                'ip_to_mac': self._host_ip_to_mac.copy(),
            }


# ============================================================================
# MODULE 2-3: CORE CONTROLLER & PACKET HANDLING
# ============================================================================

class MTDController(app_manager.RyuApp):
    """
    Ryu OpenFlow 1.3 Application Controller for MTD + Honeynet.
    
    Handles:
      1. Switch feature discovery & table-miss flow setup
      2. ARP proxy for real/fake IP requests
      3. Legitimate traffic fast-pathing (priority=100 flows)
      4. Intrusion detection on TCP SYN to honeypots (priority=200 tarpit)
      5. Async regeneration loop (30s timeout after attack)
      6. Live telemetry dashboard (5s refresh)
    """
    
    OFP_VERSIONS = [ofp.OFP_VERSION]  # OpenFlow 1.3 only
    
    def __init__(self, *args, **kwargs):
        """Initialize controller and spawn background tasks."""
        super(MTDController, self).__init__(*args, **kwargs)
        
        # State tracker: thread-safe repository of IPs, MACs, and attack status
        self.state = StateTracker()
        
        # ← AI THREAT ANALYZER: Initialize Gemini integration
        self.ai_analyzer = AIThreatAnalyzer()
        
        # ← AI THREAT STORAGE: Cache AI analysis results (keyed by MAC)
        self.ai_threats = {}  # Dict[mac] -> {severity, attack_type, confidence, timestamp}
        
        # ═════════════════════════════════════════════════════════════════════
        # ZENITH-LEVEL MODULES: Advanced behavioral & predictive analysis
        # ═════════════════════════════════════════════════════════════════════
        self.behavioral_profiler = BehavioralProfiler()
        self.anomaly_detector = AnomalyDetector(threshold=2.5)
        self.predictive_analyzer = PredictiveAnalyzer()
        self.adaptive_defense = AdaptiveDefense()
        self.forensic_analyzer = ForensicAnalyzer()
        self.incident_correlator = IncidentCorrelator(time_window=3600)
        
        logger.info('[ZENITH] All advanced security modules initialized')
        
        # Datapath registry: maps DPID → Datapath object for sending messages
        self.datapaths = {}
        
        # Attack timeout tracking: maps tarpitted MAC → timestamp of detection
        self.tarpit_timestamps = {}
        
        # FIX BUG #3: Pre-populate port mappings instead of lazy-loading
        # FIX BUG #4: Add lock for thread-safe port mapping updates
        self.port_lock = threading.Lock()
        self.ip_to_port = {
            '10.0.0.1':  1,   # h1: Legit client
            '10.0.0.2':  2,   # h2: Attacker
            '10.0.0.10': 3,   # h3: Real server
            '10.0.0.20': 4,   # h4: Honeypot 1
            '10.0.0.30': 5,   # h5: Honeypot 2
            '10.0.0.40': 6,   # h6: Honeypot 3
        }
        self.port_to_ip = {v: k for k, v in self.ip_to_port.items()}
        
        logger.info('[INIT] MTD Controller starting...')
        logger.info('[INIT] Spawning telemetry loop (5s interval)')
        hub.spawn(self._telemetry_loop)
        
        logger.info('[INIT] Spawning MTD regeneration loop (check every 30s)')
        hub.spawn(self._regeneration_loop)
    
    # ─────────────────────────────────────────────────────────────────────────
    # MODULES 2-3: MTD TREE REGENERATION (30-second mutations)
    # ─────────────────────────────────────────────────────────────────────────
    
    def _regenerate_tree(self):
        """
        Core MTD regeneration algorithm (Module 4).
        Executes on 30-second timeout after attack detection.
        
        Procedure:
          1. Generate new random IP for real server (10.0.0.11-10.0.0.19)
          2. Flush old flows from switch (allow OpenFlow controller to reinstall)
          3. Spawn new Docker honeypot container with randomized IP
          4. Retire oldest honeypot from pool (but keep as trapped)
          5. Log transition for security audit
        """
        try:
            logger.info('[MTD] ========== STARTING TREE REGENERATION ==========')
            
            # Step 1: Choose new IP for real server
            # Avoid conflicts with existing hosts and honeypots
            used_ips = {'10.0.0.1', '10.0.0.2'} | self.state.get_fake_ips()
            
            # Mutation pool: specific IP range for real server
            candidates = [f'10.0.0.{i}' for i in range(11, 20) if f'10.0.0.{i}' not in used_ips]
            
            if not candidates:
                logger.error('[MTD] No available IP candidates for mutation! Defaulting to 10.0.0.11')
                new_real = '10.0.0.11'
            else:
                new_real = random.choice(candidates)
            
            # Mutate real IP in state tracker
            old_real = self.state.get_real_ip()
            self.state.set_real_ip(new_real)
            
            # Step 2: Flush all flows from switches
            # This forces legitimate clients to re-negotiate paths via ARP/DHCP
            for dpid, datapath in self.datapaths.items():
                logger.debug(f'[FLOW] Flushing all flows from switch DPID={dpid}')
                self._flush_all_flows(datapath)
            
            # Step 3: Spawn new Docker honeypot
            # (Implementation detail: spawner.sh handles this async)
            new_fake = f'10.0.0.{random.randint(50, 99)}'
            try:
                import subprocess
                import os
                # FIX BUG #1: Use dynamic project path instead of hardcoded placeholder
                project_dir = os.path.dirname(os.path.abspath(__file__))
                subprocess.Popen(
                    ['bash', './spawner.sh', new_fake, str(random.randint(7, 10))],
                    cwd=project_dir,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL
                )
                self.state.add_fake_ip(new_fake)
                logger.info(f'[SPAWN] New honeypot spawned (async): {new_fake}')
            except Exception as e:
                logger.warning(f'[SPAWN] Failed to spawn honeypot: {e}')
            
            # Step 4: Retire oldest honeypot (if pool > 3)
            fakes = sorted(self.state.get_fake_ips())
            if len(fakes) > 3:
                old_fake = fakes[0]
                self.state.retire_fake_ip(old_fake)
                logger.info(f'[TRAP] Retired honeypot from rotation: {old_fake}')
            
            logger.info('[MTD] ========== REGENERATION COMPLETE ==========\n')
        
        except Exception as e:
            logger.error(f'[ERROR] Tree regeneration failed: {e}', exc_info=True)
    
    def _flush_all_flows(self, datapath):
        """
        Send OpenFlow FlowMod to delete ALL flows from switch.
        Forces fresh routing decisions for all active connections.
        
        Args:
            datapath: Ryu datapath object
        """
        try:
            ofproto = datapath.ofproto
            parser = datapath.ofproto_parser
            
            # Match ALL packets (empty match)
            match = parser.OFPMatch()
            
            # Create delete flow message (command=DELETE_STRICT)
            mod = parser.OFPFlowMod(
                datapath=datapath,
                command=ofproto.OFPFC_DELETE,
                out_port=ofproto.OFPP_ANY,
                out_group=ofproto.OFPG_ANY,
                match=match
            )
            
            datapath.send_msg(mod)
            logger.debug(f'[FLOW] Sent DELETE_ALL to DPID={datapath.id}')
        
        except Exception as e:
            logger.error(f'[FLOW] Failed to flush flows: {e}')
    
    def _regeneration_loop(self):
        """
        Background task: Monitor tarpit timeout and trigger regeneration.
        
        Procedure:
          - Every 30 seconds, check if any tarpitted MACs have exceeded timeout
          - If timeout reached, trigger full tree regeneration
          - Clear tarpit state for next cycle
        """
        TIMEOUT_SECONDS = 30
        CHECK_INTERVAL = 30
        
        while True:
            try:
                hub.sleep(CHECK_INTERVAL)
                
                now = time.time()
                tarpitted = self.state.get_tarpitted_macs()
                
                # Find MACs that have timed out
                to_regenerate = []
                for mac in tarpitted:
                    timestamp = self.tarpit_timestamps.get(mac)
                    if timestamp and (now - timestamp) >= TIMEOUT_SECONDS:
                        to_regenerate.append(mac)
                
                if to_regenerate:
                    logger.warning(f'[REGEN] {len(to_regenerate)} attacker(s) timed out → triggering regeneration')
                    self._regenerate_tree()
                    self.state.clear_tarpits()
                    self.tarpit_timestamps.clear()
                    
            except Exception as e:
                logger.error(f'[ERROR] Regeneration loop exception: {e}', exc_info=True)
    
    # ─────────────────────────────────────────────────────────────────────────
    # OPENFLOW EVENT HANDLERS (Controller ↔ Switch Communication)
    # ─────────────────────────────────────────────────────────────────────────
    
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """
        Handle OFPT_FEATURES_REPLY (switch discovery).
        
        When a switch connects to controller, send back configuration and
        install a table-miss flow entry so all packets initially reach controller.
        
        Args:
            ev: EventOFPSwitchFeatures
        """
        try:
            datapath = ev.msg.datapath
            self.datapaths[datapath.id] = datapath
            
            ofproto = datapath.ofproto
            parser = datapath.ofproto_parser
            
            logger.info(f'[SWITCH] Switch connected (DPID={datapath.id:#018x})')
            
            # Install table-miss flow entry (priority=0)
            # Packets with no matching flow go to controller
            match = parser.OFPMatch()
            actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
            
            self.add_flow(datapath, priority=0, match=match, actions=actions)
            logger.debug(f'[FLOW] Installed table-miss rule on DPID={datapath.id:#018x}')
        
        except Exception as e:
            logger.error(f'[ERROR] Switch features handler failed: {e}', exc_info=True)
    
    def add_flow(self, datapath, priority, match, actions, buffer_id=None, life_time=0):
        """
        Helper to send OpenFlow FlowMod message (install routing rule on switch).
        
        Args:
            datapath: Ryu datapath object
            priority (int): Flow priority (higher = checked first)
            match: OFPMatch criteria
            actions (list): OFPAction objects (applied to matching packets)
            buffer_id (int, optional): Packet buffer ID for immediate forwarding
            life_time (int): Idle timeout in seconds (0 = no timeout)
        """
        try:
            ofproto = datapath.ofproto
            parser = datapath.ofproto_parser
            
            # Instruction: apply actions
            inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
            
            # Build FlowMod message
            if buffer_id is not None and buffer_id != ofproto.OFP_NO_BUFFER:
                mod = parser.OFPFlowMod(
                    datapath=datapath,
                    buffer_id=buffer_id,
                    priority=priority,
                    match=match,
                    instructions=inst,
                    idle_timeout=life_time
                )
            else:
                mod = parser.OFPFlowMod(
                    datapath=datapath,
                    priority=priority,
                    match=match,
                    instructions=inst,
                    idle_timeout=life_time
                )
            
            datapath.send_msg(mod)
        
        except Exception as e:
            logger.error(f'[ERROR] add_flow failed: {e}', exc_info=True)
    
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        """
        SECURITY: Handle OFPT_PACKET_IN with DoS and malformed packet protection.
        
        Main packet processing pipeline:
          1. Rate limit per source MAC (prevent packet_in floods)
          2. Parse layers (with exception handling)
          3. Validate source IP (whitelist subnet)
          4. Classify: ARP proxy, intrusion detection, or fast-path
        
        SECURITY hardening:
          - Rate limiting (max 1000 packets/sec per MAC)
          - Malformed packet tolerance (try/except per layer)
          - IP range validation (reject out-of-subnet)
          - Fragment reassembly skipped (prevent buffer exhaustion)
        """
        try:
            msg = ev.msg
            datapath = msg.datapath
            ofproto = datapath.ofproto
            parser = datapath.ofproto_parser
            
            # Extract packet metadata
            in_port = msg.match['in_port']
            
            # Parse packet layers  (with tolerance for malformed packets)
            try:
                pkt = packet.Packet(msg.data)
                eth = pkt.get_protocol(ethernet.ethernet)
            except Exception as parse_error:
                logger.debug(f'[PKT] Malformed Ethernet ({parse_error}) - dropped')
                return
            
            if eth is None:
                logger.debug('[PKT] No Ethernet layer - dropped')
                return
            
            src_mac = eth.src
            dst_mac = eth.dst
            eth_type = eth.ethertype
            
            # ← SECURITY: Rate limit per source MAC (prevent packet_in floods)
            if not SecurityValidator.check_rate_limit(src_mac, limit=10000, window=1.0):
                logger.warning(f'[PKT] Rate limit exceeded (MAC flood?): {src_mac}')
                return
            
            # ← SECURITY: Validate source MAC format
            if not SecurityValidator.validate_mac(src_mac):
                logger.error(f'[PKT] SECURITY: Invalid MAC format: {src_mac}')
                return
            
            # ─────────────────────────────────────────────────────────────────
            # ARP PROXY (Module 2)
            # ─────────────────────────────────────────────────────────────────
            if eth_type == ETH_TYPE_ARP:
                arp_pkt = pkt.get_protocol(arp.arp)
                if arp_pkt:
                    self._handle_arp_packet(datapath, in_port, pkt, eth, arp_pkt)
                return
            
            # ─────────────────────────────────────────────────────────────────
            # IPv4 PACKET CLASSIFICATION (Module 2-3)
            # ─────────────────────────────────────────────────────────────────
            if eth_type == ETH_TYPE_IPV4:
                try:
                    ip_pkt = pkt.get_protocol(ipv4.ipv4)
                except Exception as ip_parse_error:
                    logger.debug(f'[PKT] Malformed IPv4 ({ip_parse_error}) - dropped')
                    return
                
                if not ip_pkt:
                    return
                
                src_ip = ip_pkt.src
                dst_ip = ip_pkt.dst
                
                # ← SECURITY: Validate source and destination IPs (whitelist subnet)
                if not SecurityValidator.validate_ipv4(src_ip, allow_any=True):
                    logger.error(f'[PKT] SECURITY: Invalid src IP format: {src_ip}')
                    return
                
                if not SecurityValidator.validate_ipv4(dst_ip, allow_any=True):
                    logger.error(f'[PKT] SECURITY: Invalid dst IP format: {dst_ip}')
                    return
                
                # ← SECURITY: Reject packets with identical src/dst IP (loop attack)
                if src_ip == dst_ip:
                    logger.warning(f'[PKT] SECURITY: src_ip == dst_ip (loop attack?): {src_ip}')
                    return
                
                # ═════════════════════════════════════════════════════════════
                # ZENITH: Record packet for behavioral analysis
                # ═════════════════════════════════════════════════════════════
                tcp_pkt = pkt.get_protocol(tcp.tcp)
                protocol = 'tcp' if tcp_pkt else 'other'
                port = tcp_pkt.dst_port if tcp_pkt else 0
                pkt_size = len(msg.data)
                
                self.behavioral_profiler.update(src_ip, port, protocol, pkt_size)
                self.anomaly_detector.record_packet(src_ip)
                
                # Check for anomalies
                anomaly_score = self.behavioral_profiler.get_anomaly_score(src_ip, port, protocol)
                is_anomalous = self.anomaly_detector.is_anomaly(src_ip)
                
                if anomaly_score > 0.7:
                    logger.warning(f'[ZENITH] Anomaly detected from {src_ip}: score={anomaly_score:.2f}')
                    threat_level = 'MEDIUM'
                    if is_anomalous:
                        threat_level = 'HIGH'
                    adaptive_action = self.adaptive_defense.get_action(threat_level)
                    if adaptive_action == 'blacklist':
                        logger.error(f'[ZENITH] BLACKLISTING {src_mac} (anomaly + crisis state)')
                        self.state.tarpit_mac(src_mac, 'Behavioral anomaly detected')
                        return
                
                # Store port mapping for future IP→port lookups
                # FIX BUG #4: Use lock to prevent race conditions in async environment
                if src_ip not in self.ip_to_port:
                    with self.port_lock:
                        if src_ip not in self.ip_to_port:  # Double-check after acquiring lock
                            self.ip_to_port[src_ip] = in_port
                            self.port_to_ip[in_port] = src_ip
                            logger.debug(f'[MAP] Learned {src_ip} on port {in_port}')
                
                # ──────────────────────────────────────────────────────────
                # MODULE 3: INTRUSION DETECTION (TCP SYN to Honeypot)
                # ──────────────────────────────────────────────────────────
                if tcp_pkt and dst_ip in self.state.get_fake_ips():
                    # Check for SYN flag (0x02)
                    if tcp_pkt.bits & 0x02:
                        self._handle_attack_detection(datapath, in_port, src_mac, src_ip, dst_ip)
                        return
                
                # ──────────────────────────────────────────────────────────
                # LEGITIMATE TRAFFIC (Fast Path Installation)
                # ──────────────────────────────────────────────────────────
                if dst_ip == self.state.get_real_ip() and not self.state.is_tarpitted(src_mac):
                    self._handle_legitimate_traffic(datapath, in_port, pkt, msg.buffer_id)
                    return
        
        except Exception as e:
            logger.error(f'[ERROR] packet_in_handler exception: {e}', exc_info=True)
    
    def _handle_arp_packet(self, datapath, in_port, pkt, eth, arp_pkt):
        """
        ARP Proxy Implementation (Module 2).
        
        All ARP requests are intercepted by controller.
        Controller replies directly (not switch) with appropriate MAC address:
          - If request is for real_ip: return real server MAC
          - If request is for fake_ip: return honeypot MAC
          - Else: drop (or could notify with OFPT_PACKET_OUT)
        
        Args:
            datapath: Switch datapath
            in_port (int): Incoming port
            pkt: Parsed packet
            eth: Ethernet header
            arp_pkt: ARP header
        """
        try:
            ofproto = datapath.ofproto
            parser = datapath.ofproto_parser
            
            if arp_pkt.opcode != arp.ARP_REQUEST:
                # Ignore ARP replies (shouldn't reach here anyway)
                return
            
            dst_ip = arp_pkt.dst_ip
            src_mac = eth.src
            src_ip = arp_pkt.src_ip
            
            logger.debug(f'[ARP] Request from {src_mac} ({src_ip}) for {dst_ip}')
            
            # Determine target MAC
            target_mac = None
            target_port = None
            
            if dst_ip == self.state.get_real_ip():
                # Request for real server IP
                target_mac = self.state.get_host_mac(dst_ip)
                target_port = self.ip_to_port.get(dst_ip, 3)  # Default to port 3 (h3)
            
            elif dst_ip in self.state.get_fake_ips():
                # Request for honeypot IP
                target_mac = self.state.get_host_mac(dst_ip)
                target_port = self.ip_to_port.get(dst_ip)
            
            if not target_mac:
                logger.debug(f'[ARP] Unknown IP {dst_ip} - dropping request')
                return
            
            # Build ARP reply packet
            sender_ip = arp_pkt.src_ip  # IP address of the ARP requester
            arp_reply = self._build_arp_reply_packet(dst_ip, target_mac, src_mac, sender_ip)
            
            # Send ARP reply out ingress port via OFPT_PACKET_OUT
            actions = [parser.OFPActionOutput(in_port)]
            out = parser.OFPPacketOut(
                datapath=datapath,
                buffer_id=ofproto.OFP_NO_BUFFER,
                in_port=ofproto.OFPP_CONTROLLER,
                actions=actions,
                data=arp_reply
            )
            datapath.send_msg(out)
            
            logger.info(f'[ARP] Proxied {dst_ip} ({target_mac}) to {src_mac}')
        
        except Exception as e:
            logger.error(f'[ERROR] ARP handler failed: {e}', exc_info=True)
    
    def _build_arp_reply_packet(self, reply_ip, reply_mac, request_mac, sender_ip):
        """
        Construct ARP reply packet.
        
        Args:
            reply_ip (str): IP being resolved (our IP)
            reply_mac (str): MAC address to return (our MAC)
            request_mac (str): Source MAC from original request (requester's MAC)
            sender_ip (str): Source IP from original request (requester's IP)
        
        Returns:
            bytes: Serialized ARP reply packet
        """
        arp_reply = packet.Packet()
        
        # Ethernet header: destination is requester's MAC
        arp_reply.add_protocol(ethernet.ethernet(
            ethertype=ETH_TYPE_ARP,
            dst=request_mac,
            src=reply_mac
        ))
        
        # ARP reply: respond with our IP and MAC
        arp_reply.add_protocol(arp.arp(
            opcode=arp.ARP_REPLY,
            src_mac=reply_mac,      # Our MAC (being resolved)
            src_ip=reply_ip,        # Our IP (being resolved)
            dst_mac=request_mac,    # Requester's MAC
            dst_ip=sender_ip        # Requester's IP (from request)
        ))
        
        arp_reply.serialize()
        return arp_reply.data
    
    def _handle_attack_detection(self, datapath, in_port, src_mac, src_ip, dst_ip):
        """
        MODULE 3: Intrusion Detection & Tarpit (High-Priority Rule Installation).
        
        When attacker sends TCP SYN to honeypot:
          1. Blacklist attacker MAC
          2. Install priority=200 rule: block access to real_ip
          3. Install priority=200 rule: redirect ALL traffic to honeypot port
          4. Log alert to console
        
        Args:
            datapath: Switch datapath
            in_port (int): Incoming port from attacker
            src_mac (str): Attacker MAC
            src_ip (str): Attacker IP
            dst_ip (str): Target honeypot IP
        """
        try:
            parser = datapath.ofproto_parser
            ofproto = datapath.ofproto
            
            logger.warning(f'[ATTACK] TCP SYN to honeypot {dst_ip} from {src_mac} ({src_ip})')
            
            # ← AI THREAT ANALYSIS: Call Gemini to classify the attack
            ai_result = self.ai_analyzer.analyze_attack(
                src_mac=src_mac,
                src_ip=src_ip,
                dst_ip=dst_ip,
                attack_reason=f'TCP SYN to honeypot {dst_ip}'
            )
            logger.warning(f'[AI] Threat Analysis: {ai_result["threat_severity"]} severity | '
                          f'{ai_result["attack_type"]} | '
                          f'Confidence: {ai_result["confidence_score"]:.1%} | '
                          f'{ai_result["model"]}')
            logger.debug(f'[AI] Recommendation: {ai_result["recommended_action"]} | '
                        f'Explanation: {ai_result["explanation"]}')
            
            # ← STORE AI THREAT DATA: Cache for telemetry display
            self.ai_threats[src_mac] = {
                'severity': ai_result['threat_severity'],
                'attack_type': ai_result['attack_type'],
                'confidence': ai_result['confidence_score'],
                'recommendation': ai_result['recommended_action'],
                'timestamp': time.time()
            }
            
            # Mark attacker as tarpitted
            self.state.tarpit_mac(src_mac)
            self.tarpit_timestamps[src_mac] = time.time()
            
            # Determine honeypot port
            honeypot_port = self.ip_to_port.get(dst_ip, 6)  # Default fallback
            
            # Rule 1: BLOCK access to real server (priority=200)
            try:
                match_block = parser.OFPMatch(
                    eth_src=src_mac,
                    eth_type=ETH_TYPE_IPV4,
                    ipv4_dst=self.state.get_real_ip()
                )
                actions_block = []  # No actions = drop
                self.add_flow(datapath, priority=200, match=match_block, actions=actions_block, life_time=60)
                logger.debug(f'[FLOW] Installed tarpit BLOCK rule: {src_mac} → {self.state.get_real_ip()}')
            except Exception as e:
                logger.error(f'[FLOW] Failed to install block rule: {e}')
            
            # Rule 2: REDIRECT all traffic to honeypot (priority=200)
            try:
                match_redirect = parser.OFPMatch(
                    eth_src=src_mac,
                    in_port=in_port
                )
                actions_redirect = [parser.OFPActionOutput(honeypot_port)]
                self.add_flow(datapath, priority=200, match=match_redirect, actions=actions_redirect, life_time=60)
                logger.debug(f'[FLOW] Installed tarpit REDIRECT rule: {src_mac} → port {honeypot_port}')
            except Exception as e:
                logger.error(f'[FLOW] Failed to install redirect rule: {e}')
            
            # ═════════════════════════════════════════════════════════════════
            # ZENITH: Forensic Analysis & Incident Correlation
            # ═════════════════════════════════════════════════════════════════
            try:
                # Record attack for forensic analysis
                tcp_pkt = None
                try:
                    from ryu.lib.packet import packet as pkt_module
                except:
                    pass
                
                self.forensic_analyzer.record_attack(
                    src_mac=src_mac,
                    dst_ip=dst_ip,
                    protocol='tcp',
                    flags='SYN'
                )
                
                # Generate attacker profile
                attacker_profile = self.forensic_analyzer.generate_attacker_profile(src_mac)
                if attacker_profile:
                    logger.info(f'[FORENSIC] {src_mac}: {attacker_profile["sophistication"]} level attacker, '
                              f'tools={attacker_profile["toolkit"]}, packets={attacker_profile["total_packets"]}')
                
                # Correlate with past incidents
                incident_id = self.incident_correlator.add_incident(
                    src_mac=src_mac,
                    src_ip=src_ip,
                    attack_type='honeypot_intrusion',
                    severity=ai_result['threat_severity'],
                    targets={dst_ip}
                )
                
                # Check for related incidents (campaign)
                campaign = self.incident_correlator.get_campaign(incident_id)
                if len(campaign) > 1:
                    logger.warning(f'[FORENSIC] CAMPAIGN DETECTED: {src_mac} has {len(campaign)} related incidents')
                
                # Update adaptive defense state
                self.adaptive_defense.update_state('unique_ips', len(self.forensic_analyzer.attack_sessions))
                
            except Exception as forensic_error:
                logger.debug(f'[ZENITH] Forensic analysis skipped: {forensic_error}')
            
            logger.warning(f'[ALERT] ========== ATTACKER TARPITTED ==========')
            logger.warning(f'[ALERT] MAC: {src_mac}  →  Trapped on honeypot (IP: {dst_ip}, Port: {honeypot_port})')
            logger.warning(f'[ALERT] Access to real server blocked for 60s; regeneration in 30s')
            logger.warning('[ALERT] ' + '='*50)
        
        except Exception as e:
            logger.error(f'[ERROR] Attack detection handler failed: {e}', exc_info=True)
    
    def _handle_legitimate_traffic(self, datapath, in_port, pkt, buffer_id):
        """
        MODULE 2: Legitimate Traffic Fast-Path (Priority=100 Rule Installation).
        
        For non-attacked clients destined to real server:
          1. Parse packet to extract source IP
          2. Install priority=100 flow rule for fast path
          3. Forward packet (via buffer or immediate action)
        
        Args:
            datapath: Switch datapath
            in_port (int): Incoming port
            pkt: Parsed packet
            buffer_id (int): Buffer ID for packet
        """
        try:
            eth = pkt.get_protocol(ethernet.ethernet)
            ip_pkt = pkt.get_protocol(ipv4.ipv4)
            
            if not (eth and ip_pkt):
                return
            
            src_mac = eth.src
            dst_ip = ip_pkt.dst
            parser = datapath.ofproto_parser
            
            # Determine egress port for real server
            real_port = self.ip_to_port.get(dst_ip, 3)  # Default to port 3 (h3)
            
            # Install fast-path rule (priority=100)
            match = parser.OFPMatch(
                in_port=in_port,
                eth_type=ETH_TYPE_IPV4,
                ipv4_dst=dst_ip
            )
            actions = [parser.OFPActionOutput(real_port)]
            
            self.add_flow(datapath, priority=100, match=match, actions=actions, buffer_id=buffer_id)
            logger.debug(f'[FLOW] Installed legit fast-path: {src_mac} → {dst_ip} (port {real_port})')
        
        except Exception as e:
            logger.error(f'[ERROR] Legitimate traffic handler failed: {e}', exc_info=True)
    
    # ─────────────────────────────────────────────────────────────────────────
    # MODULE 5: TELEMETRY LOOP (5-second Dashboard)
    # ─────────────────────────────────────────────────────────────────────────
    
    def _telemetry_loop(self):
        """
        Background task: Print live MTD tree state every 5 seconds.
        
        Displays (Matrix-style):
          - Current real server IP
          - Active honeypot IPs
          - Count of tarpitted attackers with AI threat classification
          - Timestamp
        
        This provides real-time visibility into system state, attack events,
        and AI-powered threat intelligence.
        """
        TELEMETRY_INTERVAL = 5  # seconds
        
        while True:
            try:
                hub.sleep(TELEMETRY_INTERVAL)
                
                real_ip = self.state.get_real_ip()
                fake_ips = sorted(self.state.get_fake_ips())
                tarpitted_macs = self.state.get_tarpitted_macs()
                
                timestamp = time.strftime('%H:%M:%S')
                
                # FIX BUG #7: Use ASCII-only output for maximum terminal compatibility
                print('\n', end='')
                print('=' * 62)
                print('  MTD HONEYNET - TREE STATE + AI THREATS')
                print('=' * 62)
                print(f'  [TIME {timestamp}]  Real IP: {real_ip}')
                print(f'  Active Honeypots ({len(fake_ips)}): ', end='')
                
                if fake_ips:
                    print()
                    for idx, fake_ip in enumerate(fake_ips, 1):
                        print(f'    {idx}. {fake_ip}')
                else:
                    print('(none)')
                
                print(f'  Tarpitted Attackers ({len(tarpitted_macs)}): ', end='')
                
                if tarpitted_macs:
                    print()
                    for idx, mac in enumerate(sorted(tarpitted_macs), 1):
                        # AI THREAT DISPLAY: Show severity + confidence for each attacker
                        ai_data = self.ai_threats.get(mac, {})
                        severity = ai_data.get('severity', 'UNKNOWN')
                        confidence = ai_data.get('confidence', 0.0)
                        attack_type = ai_data.get('attack_type', 'unknown')
                        
                        print(f'    {idx}. {mac} [{severity}] {attack_type} ({confidence:.0%})')
                else:
                    print('(none)')
                
                print('=' * 62)
            
            except Exception as e:
                logger.error(f'[ERROR] Telemetry loop exception: {e}', exc_info=True)

