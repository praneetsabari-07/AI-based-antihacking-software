"""
ZENITH SECURITY SYSTEM - COUNTERMEASURE IMPLEMENTATIONS
Critical fixes for identified vulnerabilities
Author: Security Team
Date: 2026-04-01
"""

import logging
import time
import hashlib
import threading
from typing import Dict, List, Optional, Any
from collections import defaultdict, deque
from datetime import datetime, timedelta
import gzip
import base64

logger = logging.getLogger(__name__)


# ========== COUNTERMEASURE #1: Gemini API Fallback & Local Confidence ==========
class GeminiAPIFallbackHandler:
    """
    COUNTERMEASURE for: Gemini API Rate-Limiting Bypass (CRITICAL)
    
    Implementation:
    - Local fallback heuristic when API quota exhausted
    - Conservative blocking during API unavailability
    - Rate-limiting awareness with quota tracking
    """
    
    def __init__(self):
        self.api_quota = 15  # Free tier: 15 requests/min
        self.quota_reset_time = datetime.now() + timedelta(minutes=1)
        self.calls_this_minute = 0
        self.api_available = True
        
    def track_api_call(self) -> bool:
        """Track API calls and enforce quota."""
        now = datetime.now()
        
        # Reset counter if minute has passed
        if now >= self.quota_reset_time:
            self.calls_this_minute = 0
            self.quota_reset_time = now + timedelta(minutes=1)
        
        # Check quota
        if self.calls_this_minute >= self.api_quota:
            logger.warning("⚠️  Gemini API quota exhausted for this minute")
            self.api_available = False
            return False
        
        self.calls_this_minute += 1
        return True
    
    def get_local_fallback_confidence(self, packet: Dict) -> float:
        """
        Generate conservative local confidence when API unavailable.
        Uses multiple heuristics for robust detection.
        """
        confidence = 0.0
        
        # Heuristic 1: Port-based scoring
        if 'dst_port' in packet:
            suspicious_ports = {22, 23, 3306, 5432}  # SSH, Telnet, MySQL, Postgres
            if packet['dst_port'] in suspicious_ports:
                confidence += 0.15
        
        # Heuristic 2: Protocol entropy
        if 'protocols' in packet:
            unique_protocols = len(set(packet['protocols']))
            if unique_protocols > 5:  # Unusual protocol mixing
                confidence += 0.20
        
        # Heuristic 3: Packet rate
        if 'pps_rate' in packet:
            if packet['pps_rate'] > 5000:  # High packet rate
                confidence += 0.25
        
        # Heuristic 4: Payload analysis
        if 'payload' in packet:
            suspicious_keywords = ['DROP TABLE', 'exec(', 'system(', '/bin/bash']
            for keyword in suspicious_keywords:
                if keyword.lower() in str(packet.get('payload', '')).lower():
                    confidence += 0.30
        
        # Conservative: return minimum threshold during API outage
        if not self.api_available:
            confidence = max(confidence, 0.50)  # Conservative threshold
        
        logger.info(f"Local fallback confidence: {confidence:.2f} (API available: {self.api_available})")
        return min(confidence, 1.0)
    
    def handle_analysis(self, packet: Dict, original_confidence: float) -> Dict:
        """Handle packet analysis with API fallback."""
        
        if self.track_api_call():
            # API available - return original confidence
            return {
                "confidence": original_confidence,
                "analysis_method": "gemini_api",
                "fallback_used": False
            }
        else:
            # API unavailable - use local fallback
            fallback_confidence = self.get_local_fallback_confidence(packet)
            
            return {
                "confidence": fallback_confidence,
                "analysis_method": "local_fallback",
                "fallback_used": True,
                "action": "TARPIT" if fallback_confidence > 0.5 else "MONITOR"
            }


# ========== COUNTERMEASURE #2: MAC-IP Binding Validation ==========
class MACIPBindingValidator:
    """
    COUNTERMEASURE for: IP Spoofing via ARP Proxy Bypass (CRITICAL)
    
    Implementation:
    - Strict MAC-IP binding enforcement
    - ARP validation on all packets
    - Automatic TARPIT on binding mismatch
    """
    
    def __init__(self):
        self.valid_bindings = {}  # MAC -> IP mapping
        self.binding_lock = threading.Lock()
        self.suspicious_macs = defaultdict(int)  # Track violations per MAC
        self.blocked_macs = set()
        
    def learn_binding(self, mac: str, ip: str):
        """Learn legitimate MAC-IP binding during trust phase."""
        with self.binding_lock:
            if mac not in self.valid_bindings:
                logger.info(f"Learning binding: {mac} ↔ {ip}")
                self.valid_bindings[mac] = ip
            elif self.valid_bindings[mac] != ip:
                logger.warning(f"⚠️  Binding change detected: {mac} was {self.valid_bindings[mac]}, now {ip}")
    
    def validate_packet(self, packet: Dict) -> Dict[str, Any]:
        """Validate packet's MAC-IP binding."""
        
        src_mac = packet.get('src_mac')
        src_ip = packet.get('src_ip')
        
        if not src_mac or not src_ip:
            return {"valid": True, "reason": "No MAC/IP to validate"}
        
        with self.binding_lock:
            # Check if MAC is blocked
            if src_mac in self.blocked_macs:
                return {
                    "valid": False,
                    "reason": "MAC blocked (repeated violations)",
                    "action": "DROP"
                }
            
            # Check if unknown MAC
            if src_mac not in self.valid_bindings:
                self.suspicious_macs[src_mac] += 1
                
                if self.suspicious_macs[src_mac] > 5:
                    self.blocked_macs.add(src_mac)
                    logger.error(f"❌ BLOCKED: Unknown MAC {src_mac}")
                    return {
                        "valid": False,
                        "reason": "Unknown MAC (threshold exceeded)",
                        "action": "BLOCK"
                    }
                
                logger.warning(f"⚠️  Unknown MAC: {src_mac}")
                return {
                    "valid": False,
                    "reason": "Unknown MAC (possible spoofing)",
                    "action": "TARPIT"
                }
            
            # Check MAC-IP match
            expected_ip = self.valid_bindings[src_mac]
            if expected_ip != src_ip:
                self.suspicious_macs[src_mac] += 1
                logger.error(f"❌ MAC-IP MISMATCH: {src_mac} claims {src_ip}, should be {expected_ip}")
                
                return {
                    "valid": False,
                    "reason": f"MAC-IP mismatch: expected {expected_ip}",
                    "action": "BLOCK"
                }
            
            # All checks passed
            self.suspicious_macs[src_mac] = max(0, self.suspicious_macs[src_mac] - 1)
            return {
                "valid": True,
                "reason": "MAC-IP binding valid",
                "action": "ALLOW"
            }


# ========== COUNTERMEASURE #3: Payload Decompression & Normalization ==========
class PayloadNormalizationEngine:
    """
    COUNTERMEASURE for: Payload Pattern Obfuscation via Content Encoding (CRITICAL)
    
    Implementation:
    - Automatic decompression (gzip, deflate, etc.)
    - Decoding (base64, URL, hex, unicode escape)
    - Signature matching on normalized payload
    """
    
    @staticmethod
    def normalize_payload(payload: bytes) -> bytes:
        """
        Normalize payload by removing all encoding layers.
        Returns decoded/decompressed payload.
        """
        
        normalized = payload
        iterations = 0
        max_iterations = 10  # Prevent infinite loops
        
        while iterations < max_iterations:
            original = normalized
            
            # Try gzip decompression
            if normalized.startswith(b'\x1f\x8b'):
                try:
                    normalized = gzip.decompress(normalized)
                    logger.debug(f"Decompressed gzip layer (iteration {iterations})")
                    iterations += 1
                    continue
                except Exception as e:
                    logger.debug(f"Gzip decompress failed (iteration {iterations}): {e}")
            
            # Try base64 decode
            try:
                # Check if valid base64
                if all(c in b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=' for c in normalized):
                    decoded = base64.b64decode(normalized, validate=True)
                    if is_valid_utf8(decoded) or len(decoded) > 10:  # Valid decompression
                        normalized = decoded
                        logger.debug(f"Decoded base64 layer (iteration {iterations})")
                        iterations += 1
                        continue
            except Exception as e:
                logger.debug(f"Base64 decode failed (iteration {iterations}): {e}")
            
            # Try URL decoding
            try:
                if b'%' in normalized:
                    url_decoded = normalized.replace(b'%20', b' ')
                    for i in range(256):
                        url_decoded = url_decoded.replace(f'%{i:02X}'.encode(), bytes([i]))
                        url_decoded = url_decoded.replace(f'%{i:02x}'.encode(), bytes([i]))
                    if url_decoded != normalized:
                        normalized = url_decoded
                        logger.debug(f"Decoded URL encoding (iteration {iterations})")
                        iterations += 1
                        continue
            except Exception as e:
                logger.debug(f"URL decode failed (iteration {iterations}): {e}")
            
            # If no decompression happened, we're done
            if normalized == original:
                break
            
            iterations += 1
        
        logger.debug(f"Payload normalization complete after {iterations} iterations")
        return normalized
    
    @staticmethod
    def check_normalized_signatures(payload: bytes, signatures: List[str]) -> Optional[str]:
        """Check if normalized payload matches known malicious signatures."""
        
        normalized = PayloadNormalizationEngine.normalize_payload(payload)
        normalized_str = normalized.decode('utf-8', errors='ignore')
        
        for signature in signatures:
            if signature.lower() in normalized_str.lower():
                logger.warning(f"⚠️  Signature match after normalization: {signature}")
                return signature
        
        return None


# ========== COUNTERMEASURE #4: Baseline Integrity Monitoring ==========
class BaselineIntegrityMonitor:
    """
    COUNTERMEASURE for: Adaptive Threshold Game / Baseline Poisoning (CRITICAL)
    
    Implementation:
    - Track baseline drift over time
    - Detect suspicious baseline changes
    - Automatic reset on anomalous drift
    """
    
    def __init__(self, drift_threshold: float = 0.15):
        self.drift_threshold = drift_threshold
        self.baseline_history = deque(maxlen=168)  # 7 days (hourly samples)
        self.current_baseline = 0.15
        self.baseline_lock = threading.Lock()
        
    def record_baseline(self, baseline_value: float):
        """Record hourly baseline value."""
        with self.baseline_lock:
            self.baseline_history.append({
                "timestamp": datetime.now(),
                "value": baseline_value
            })
            self.current_baseline = baseline_value
    
    def check_baseline_drift(self) -> Dict[str, Any]:
        """
        Detect if baseline has drifted significantly.
        Returns alert if drift > threshold.
        """
        with self.baseline_lock:
            if len(self.baseline_history) < 168:  # Need 7 days of data
                return {"drift_detected": False, "reason": "Insufficient history"}
            
            # Get oldest baseline (7 days ago)
            old_baseline = self.baseline_history[0]["value"]
            current = self.baseline_history[-1]["value"]
            
            # Calculate drift percentage
            drift = abs(current - old_baseline) / max(old_baseline, 0.01)
            
            logger.info(f"Baseline drift: {drift:.2%} (old: {old_baseline:.3f}, current: {current:.3f})")
            
            if drift > self.drift_threshold:
                logger.error(f"❌ BASELINE POISONING DETECTED: Drift {drift:.2%} > {self.drift_threshold:.2%}")
                
                return {
                    "drift_detected": True,
                    "drift_percentage": drift,
                    "old_baseline": old_baseline,
                    "current_baseline": current,
                    "action": "RESET_BASELINE",
                    "reason": f"Drift exceeds threshold ({drift:.2%} > {self.drift_threshold:.2%})"
                }
            
            return {
                "drift_detected": False,
                "drift_percentage": drift,
                "reason": "Drift within acceptable range"
            }
    
    def reset_baseline(self):
        """Reset baseline to conservative defaults."""
        with self.baseline_lock:
            self.baseline_history.clear()
            self.current_baseline = 0.15
            logger.warning("🔄 Baseline reset to conservative defaults")


# ========== COUNTERMEASURE #5: Confidence-Signal Alignment Validator ==========
class ConfidenceAlignmentValidator:
    """
    COUNTERMEASURE for: Classifier Confidence Spoofing (HIGH)
    
    Implementation:
    - Validate confidence matches threat signals
    - Penalize misaligned scores
    - Log reasoning for every decision
    """
    
    @staticmethod
    def validate_confidence(confidence: float, threat_signals: Dict[str, float]) -> Dict[str, Any]:
        """
        Validate that confidence score aligns with actual threat signals.
        
        Args:
            confidence: AI model confidence (0.0-1.0)
            threat_signals: {'port_scan': 0.8, 'payload_anomaly': 0.6, ...}
        
        Returns:
            Dict with validation result and adjusted confidence
        """
        
        # Calculate expected confidence from signals
        signal_values = list(threat_signals.values())
        avg_signal = sum(signal_values) / len(signal_values) if signal_values else 0.0
        
        # Alignment check: confidence should be within 30% of average signal
        alignment_error = abs(confidence - avg_signal)
        is_aligned = alignment_error <= 0.30
        
        logger.debug(f"Confidence: {confidence:.2f}, Avg Signal: {avg_signal:.2f}, Error: {alignment_error:.2f}")
        
        if not is_aligned:
            logger.warning(f"⚠️  Confidence misaligned with signals (error: {alignment_error:.2f})")
            
            # Apply penalty: reduce confidence if signals don't support it
            if confidence > avg_signal:
                # High confidence on weak signals - reduce it
                adjusted = confidence * 0.80
            else:
                # Low confidence on strong signals - increase it
                adjusted = (confidence + avg_signal) / 2.0
            
            logger.debug(f"Adjusted confidence: {confidence:.2f} → {adjusted:.2f}")
            
            return {
                "valid": False,
                "original_confidence": confidence,
                "adjusted_confidence": adjusted,
                "alignment_error": alignment_error,
                "reason": "Confidence-signal misalignment detected",
                "action": "APPLY_PENALTY"
            }
        
        logger.debug(f"Confidence aligned with signals")
        return {
            "valid": True,
            "original_confidence": confidence,
            "adjusted_confidence": confidence,
            "alignment_error": alignment_error,
            "reason": "Confidence-signal alignment valid",
            "action": "NO_CHANGE"
        }


# ========== COUNTERMEASURE #6: Per-Flow Rate Limiting & Dropped Packet Logging ==========
class PerFlowRateLimiter:
    """
    COUNTERMEASURE for: Packet Queue Overflow DoS (MEDIUM)
    
    Implementation:
    - Per-source IP rate limiting
    - Dropped packet tracking per source
    - Automatic blocking of high-drop sources
    """
    
    def __init__(self, max_packets_per_flow_per_sec: int = 1000, drop_threshold: int = 100):
        self.max_packets_per_flow_per_sec = max_packets_per_flow_per_sec
        self.drop_threshold = drop_threshold  # Block source after N drops
        
        self.flow_stats = defaultdict(lambda: {
            "sent": 0,
            "dropped": 0,
            "last_reset": datetime.now(),
            "blocked": False
        })
        self.stats_lock = threading.Lock()
    
    def check_rate_limit(self, src_ip: str) -> Dict[str, Any]:
        """Check if packet from source exceeds rate limit."""
        
        with self.stats_lock:
            now = datetime.now()
            flow = self.flow_stats[src_ip]
            
            # Reset counter every second
            time_since_reset = (now - flow["last_reset"]).total_seconds()
            if time_since_reset >= 1.0:
                flow["sent"] = 0
                flow["last_reset"] = now
            
            # Check if blocked
            if flow["blocked"]:
                flow["dropped"] += 1
                return {
                    "allowed": False,
                    "reason": "Source IP is blocked (repeated drops)",
                    "action": "DROP"
                }
            
            # Check rate limit
            if flow["sent"] >= self.max_packets_per_flow_per_sec:
                flow["dropped"] += 1
                
                if flow["dropped"] > self.drop_threshold:
                    flow["blocked"] = True
                    logger.error(f"❌ BLOCKING {src_ip}: {flow['dropped']} dropped packets")
                    
                    return {
                        "allowed": False,
                        "reason": f"Rate limit exceeded ({flow['sent']} > {self.max_packets_per_flow_per_sec})",
                        "action": "BLOCK",
                        "blocked_drops": flow["dropped"]
                    }
                
                logger.warning(f"⚠️  {src_ip}: {flow['dropped']} dropped packets")
                return {
                    "allowed": False,
                    "reason": "Rate limit exceeded",
                    "action": "DROP",
                    "dropped_count": flow["dropped"]
                }
            
            # Packet allowed
            flow["sent"] += 1
            return {
                "allowed": True,
                "reason": "Under rate limit",
                "action": "ALLOW"
            }


# ========== COUNTERMEASURE #7: Constant-Time Response Delays (Tarpit) ==========
class ConstantTimeResponseDelay:
    """
    COUNTERMEASURE for: Tarpit Timeout Leakage (MEDIUM)
    
    Implementation:
    - Random jitter on TARPIT responses
    - Prevents timing-based inference
    """
    
    @staticmethod
    def apply_tarpit_delay():
        """Apply random tarpit delay (2-8 seconds)."""
        import random
        delay = random.uniform(2, 8)
        logger.debug(f"Applying TARPIT delay: {delay:.2f}s")
        time.sleep(delay)


# ========== HELPER FUNCTIONS ==========
def is_valid_utf8(data: bytes) -> bool:
    """Check if data is valid UTF-8."""
    try:
        data.decode('utf-8')
        return True
    except:
        return False


# ========== INTEGRATION TEST ==========
def test_all_countermeasures():
    """Test all countermeasures."""
    logger.info("=" * 80)
    logger.info("COUNTERMEASURE INTEGRATION TEST")
    logger.info("=" * 80)
    
    # Test 1: Gemini API Fallback
    logger.info("\nTest 1: Gemini API Fallback")
    gemini_handler = GeminiAPIFallbackHandler()
    for i in range(20):
        gemini_handler.track_api_call()
    
    # Test 2: MAC-IP Validation
    logger.info("\nTest 2: MAC-IP Binding Validator")
    mac_validator = MACIPBindingValidator()
    mac_validator.learn_binding("00:11:22:33:44:55", "10.0.0.1")
    result = mac_validator.validate_packet({
        "src_mac": "00:11:22:33:44:55",
        "src_ip": "10.0.0.1"
    })
    logger.info(f"  Validation result: {result}")
    
    # Test 3: Payload Normalization
    logger.info("\nTest 3: Payload Normalization")
    payload = base64.b64encode(b"DROP TABLE users")
    signatures = ["DROP TABLE"]
    match = PayloadNormalizationEngine.check_normalized_signatures(payload, signatures)
    logger.info(f"  Signature match: {match}")
    
    # Test 4: Baseline Monitoring
    logger.info("\nTest 4: Baseline Integrity Monitoring")
    baseline_monitor = BaselineIntegrityMonitor()
    for i in range(168):
        baseline_monitor.record_baseline(0.15 + (i * 0.001))
    drift_result = baseline_monitor.check_baseline_drift()
    logger.info(f"  Drift result: {drift_result}")
    
    # Test 5: Confidence Alignment
    logger.info("\nTest 5: Confidence-Signal Alignment")
    align_result = ConfidenceAlignmentValidator.validate_confidence(
        confidence=0.85,
        threat_signals={"port_scan": 0.1, "payload": 0.15}
    )
    logger.info(f"  Alignment result: {align_result}")
    
    # Test 6: Per-Flow Rate Limiting
    logger.info("\nTest 6: Per-Flow Rate Limiting")
    rate_limiter = PerFlowRateLimiter()
    for i in range(5):
        result = rate_limiter.check_rate_limit("192.168.1.100")
        logger.info(f"  Rate check {i+1}: {result['action']}")
    
    logger.info("\n" + "=" * 80)
    logger.info("ALL COUNTERMEASURE TESTS COMPLETE")
    logger.info("=" * 80)


if __name__ == "__main__":
    logging.basicConfig(level=logging.DEBUG)
    test_all_countermeasures()
