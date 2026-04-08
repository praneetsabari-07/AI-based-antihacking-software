"""
═══════════════════════════════════════════════════════════════════════════
ZENITH NEURAL DEFENSE SYSTEM - INFERENCE & RESPONSE
Stages 7-8: Real-Time Inference Engine & Automated Threat Response
═══════════════════════════════════════════════════════════════════════════
"""

import torch
import torch.nn as nn
import numpy as np
import os
import json
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, asdict
from collections import deque
import time
import subprocess
import psutil

logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════════════════════════════════════
# STAGE 7: REAL-TIME INFERENCE ENGINE
# ═══════════════════════════════════════════════════════════════════════════

@dataclass
class ThreatAssessment:
    """Comprehensive threat analysis result"""
    file_path: str
    threat_score: float
    threat_level: str
    detection_method: str
    confidence: float
    is_zero_day: bool
    anomaly_score: float
    timestamp: str
    features_hash: str
    recommended_action: str
    
    def to_dict(self):
        return asdict(self)

class HeuristicInferenceEngine:
    """Real-time multi-model ensemble inference engine"""
    
    def __init__(self, transformer_path: str = 'transformer_best.pth', 
                 vae_path: str = 'vae_best.pth', config=None):
        from neural_defense_core import (
            ZenithConfig, AdvancedFeatureExtractor, 
            ZenithMalwareTransformer, get_device
        )
        from neural_defense_training import VariationalAutoencoder
        
        self.config = config or ZenithConfig()
        self.device = get_device(self.config)
        
        logger.info(f"Initializing inference engine on {self.device}")
        
        # Load models
        self.transformer = ZenithMalwareTransformer(config=self.config).to(self.device)
        self.vae = VariationalAutoencoder().to(self.device)
        
        if os.path.exists(transformer_path):
            self.transformer.load_state_dict(torch.load(transformer_path, 
                                                        map_location=self.device))
            logger.info(f"Transformer loaded from {transformer_path}")
        
        if os.path.exists(vae_path):
            self.vae.load_state_dict(torch.load(vae_path, map_location=self.device))
            logger.info(f"VAE loaded from {vae_path}")
        
        self.transformer.eval()
        self.vae.eval()
        
        self.feature_extractor = AdvancedFeatureExtractor()
        self.cache = {}
        self.cache_queue = deque(maxlen=self.config.CACHE_SIZE)
        self.inference_times = deque(maxlen=1000)
        
        logger.info(f"Inference engine ready. Cache size: {self.config.CACHE_SIZE}")
    
    @torch.no_grad()
    def analyze_file(self, file_path: str) -> ThreatAssessment:
        """Perform comprehensive threat analysis"""
        
        start_time = time.time()
        
        # Cache check
        file_hash = self._hash_file(file_path)
        if file_hash in self.cache:
            return self.cache[file_hash]
        
        try:
            # Extract features
            features = self.feature_extractor.extract_pe_features(file_path)
            features = features.to(self.device).unsqueeze(0)
            
            scores = {}
            
            # Model ensemble
            logits, transformer_score, _ = self.transformer(features)
            scores['transformer'] = transformer_score.item()
            
            anomaly_score = self.vae.compute_anomaly_score(features)
            scores['anomaly'] = anomaly_score.item()
            
            heuristic_score = self._heuristic_analysis(file_path)
            scores['heuristic'] = heuristic_score
            
            # Weighted ensemble
            final_score = (
                0.5 * scores['transformer'] +
                0.3 * scores['anomaly'] +
                0.2 * scores['heuristic']
            )
            
            threat_level, action = self._determine_threat_level(final_score)
            
            is_zero_day = (
                scores['anomaly'] > self.config.ANOMALY_THRESHOLD and
                scores['transformer'] < 0.5
            )
            
            assessment = ThreatAssessment(
                file_path=file_path,
                threat_score=final_score,
                threat_level=threat_level,
                detection_method="Ensemble (Transformer + VAE + Heuristic)",
                confidence=max(scores.values()),
                is_zero_day=is_zero_day,
                anomaly_score=scores['anomaly'],
                timestamp=datetime.now().isoformat(),
                features_hash=file_hash,
                recommended_action=action
            )
            
            # Cache update
            self.cache[file_hash] = assessment
            self.cache_queue.append(file_hash)
            if len(self.cache_queue) == self.config.CACHE_SIZE:
                oldest = self.cache_queue.popleft()
                self.cache.pop(oldest, None)
            
            # Track performance
            inference_time = time.time() - start_time
            self.inference_times.append(inference_time)
            
            if inference_time > self.config.INFERENCE_TIMEOUT:
                logger.warning(f"Slow inference: {inference_time*1000:.2f}ms")
            
            return assessment
            
        except Exception as e:
            logger.error(f"Inference failed: {e}")
            return ThreatAssessment(
                file_path=file_path,
                threat_score=0.0,
                threat_level="ERROR",
                detection_method="Error",
                confidence=0.0,
                is_zero_day=False,
                anomaly_score=0.0,
                timestamp=datetime.now().isoformat(),
                features_hash="",
                recommended_action="MANUAL_REVIEW"
            )
    
    def _determine_threat_level(self, score: float) -> Tuple[str, str]:
        """Map threat score to level and action"""
        if score >= self.config.CRITICAL_THRESHOLD:
            return "CRITICAL", "IMMEDIATE_QUARANTINE_AND_KILL"
        elif score >= self.config.THREAT_THRESHOLD:
            return "HIGH", "QUARANTINE_AND_ALERT"
        elif score >= 0.7:
            return "MODERATE", "MONITOR_AND_LOG"
        elif score >= 0.5:
            return "SUSPICIOUS", "ENHANCED_MONITORING"
        else:
            return "BENIGN", "ALLOW"
    
    def _heuristic_analysis(self, file_path: str) -> float:
        """Rule-based heuristic analysis"""
        score = 0.0
        
        try:
            stat = os.stat(file_path)
            
            # Size heuristics
            if stat.st_size < 1024:
                score += 0.2
            elif stat.st_size > 100 * 1024 * 1024:
                score += 0.1
            
            # Location heuristics
            suspicious_dirs = ['/tmp/', 'Temp', 'Downloads']
            if any(d in file_path for d in suspicious_dirs):
                score += 0.3
            
            # Recency
            if time.time() - stat.st_ctime < 3600:
                score += 0.2
            
            # Entropy
            with open(file_path, 'rb') as f:
                data = f.read(10000)
                entropy = self.feature_extractor._calculate_entropy(data)
                if entropy > 0.9:
                    score += 0.3
        
        except Exception as e:
            logger.error(f"Heuristic analysis failed: {e}")
        
        return min(score, 1.0)
    
    @staticmethod
    def _hash_file(file_path: str) -> str:
        """Compute SHA256 hash"""
        import hashlib
        sha256 = hashlib.sha256()
        try:
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b''):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except:
            return ""
    
    def get_performance_stats(self) -> Dict[str, float]:
        """Get inference performance stats"""
        if not self.inference_times:
            return {}
        
        times_ms = [t * 1000 for t in self.inference_times]
        return {
            'avg_inference_ms': np.mean(times_ms),
            'p50_inference_ms': np.percentile(times_ms, 50),
            'p95_inference_ms': np.percentile(times_ms, 95),
            'p99_inference_ms': np.percentile(times_ms, 99),
            'cache_size': len(self.cache),
            'cache_hit_rate': len(self.cache) / max(len(self.cache_queue), 1)
        }

# ═══════════════════════════════════════════════════════════════════════════
# STAGE 8: AUTOMATED THREAT RESPONSE ENGINE
# ═══════════════════════════════════════════════════════════════════════════

class ThreatResponseEngine:
    """Automated threat mitigation system"""
    
    def __init__(self):
        self.quarantine_dir = Path("/var/quarantine/zenith/") if os.name != 'nt' else Path("C:\\Quarantine\\Zenith\\")
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        
        self.logger = logging.getLogger(__name__)
        self.action_history = deque(maxlen=10000)
        
        self.stats = {
            'quarantined': 0,
            'killed': 0,
            'network_isolated': 0,
            'alerts_sent': 0
        }
        
        logger.info(f"Response engine initialized. Quarantine: {self.quarantine_dir}")
    
    def execute_response(self, assessment: ThreatAssessment) -> Dict[str, bool]:
        """Execute automated response"""
        
        action = assessment.recommended_action
        results = {}
        
        try:
            if action == "IMMEDIATE_QUARANTINE_AND_KILL":
                results['quarantine'] = self._quarantine_file(assessment.file_path)
                results['kill_process'] = self._kill_process(assessment.file_path)
                results['alert'] = self._send_alert(assessment, "CRITICAL")
                
                self.stats['quarantined'] += results['quarantine']
                self.stats['killed'] += results['kill_process']
                self.stats['alerts_sent'] += results['alert']
                
            elif action == "QUARANTINE_AND_ALERT":
                results['quarantine'] = self._quarantine_file(assessment.file_path)
                results['alert'] = self._send_alert(assessment, "HIGH")
                
                self.stats['quarantined'] += results['quarantine']
                self.stats['alerts_sent'] += results['alert']
                
            elif action == "MONITOR_AND_LOG":
                results['log'] = self._log_threat(assessment)
                
            elif action == "ENHANCED_MONITORING":
                results['monitor'] = True
                results['log'] = self._log_threat(assessment)
            
            else:
                results['allow'] = True
            
            self.action_history.append({
                'timestamp': datetime.now().isoformat(),
                'file': assessment.file_path,
                'action': action,
                'threat_score': assessment.threat_score,
                'results': results
            })
            
            return results
            
        except Exception as e:
            logger.error(f"Response execution failed: {e}")
            return {'error': str(e)}
    
    def _quarantine_file(self, file_path: str) -> bool:
        """Move file to quarantine"""
        try:
            source = Path(file_path)
            if not source.exists():
                return False
            
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            dest = self.quarantine_dir / f"{timestamp}_{source.name}.quarantine"
            
            import shutil
            shutil.move(str(source), str(dest))
            
            # Save metadata
            metadata = {
                'original_path': str(source),
                'quarantine_time': timestamp,
                'quarantine_path': str(dest)
            }
            
            with open(str(dest) + '.metadata', 'w') as f:
                json.dump(metadata, f, indent=2)
            
            logger.warning(f"File quarantined: {file_path}")
            return True
            
        except Exception as e:
            logger.error(f"Quarantine failed: {e}")
            return False
    
    def _kill_process(self, file_path: str) -> bool:
        """Terminate process running this file"""
        try:
            for proc in psutil.process_iter(['pid', 'exe']):
                try:
                    if proc.info['exe'] and file_path in proc.info['exe']:
                        pid = proc.info['pid']
                        proc.kill()
                        logger.warning(f"Killed PID {pid}: {file_path}")
                        return True
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            return False
            
        except Exception as e:
            logger.error(f"Process kill failed: {e}")
            return False
    
    def _send_alert(self, assessment: ThreatAssessment, priority: str) -> bool:
        """Send security alert"""
        
        alert = {
            'priority': priority,
            'timestamp': assessment.timestamp,
            'file': assessment.file_path,
            'threat_score': assessment.threat_score,
            'threat_level': assessment.threat_level,
            'is_zero_day': assessment.is_zero_day,
            'action': assessment.recommended_action
        }
        
        logger.critical(f"SECURITY ALERT [{priority}]: {json.dumps(alert)}")
        
        # Could integrate with SIEM platform here
        return True
    
    def _log_threat(self, assessment: ThreatAssessment) -> bool:
        """Log threat to audit trail"""
        try:
            log_entry = assessment.to_dict()
            
            audit_file = Path("threat_audit.jsonl")
            with open(audit_file, 'a') as f:
                f.write(json.dumps(log_entry) + '\n')
            
            return True
        except Exception as e:
            logger.error(f"Logging failed: {e}")
            return False
    
    def get_statistics(self) -> Dict[str, int]:
        """Get response statistics"""
        return self.stats.copy()
