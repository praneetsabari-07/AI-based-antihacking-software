"""
═══════════════════════════════════════════════════════════════════════════
ZENITH NEURAL DEFENSE SYSTEM - ORCHESTRATION
Stages 9-10: Self-Evolution & Complete System Integration
═══════════════════════════════════════════════════════════════════════════
"""

import torch
import torch.nn.functional as F
import torch.optim as optim
from torch.utils.data import DataLoader, TensorDataset
import numpy as np
import logging
import asyncio
import time
import os
import json
from pathlib import Path
from typing import Dict, List, Optional, Any
from datetime import datetime
from collections import deque
import threading
import queue

logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════════════════════════════════════
# STAGE 9: SELF-EVOLUTION FEEDBACK LOOP
# ═══════════════════════════════════════════════════════════════════════════

class FeedbackLoop:
    """Continuous learning system evolving from human feedback"""
    
    def __init__(self, models: Dict[str, torch.nn.Module], config=None):
        from neural_defense_core import ZenithConfig
        
        self.config = config or ZenithConfig()
        self.models = models
        self.device = torch.device(self.config.DEVICE)
        
        self.false_positives = deque(maxlen=1000)
        self.false_negatives = deque(maxlen=1000)
        self.confirmed_threats = deque(maxlen=10000)
        
        self.learning_buffer = []
        self.buffer_threshold = 100
        
        self.model_versions = []
        
        logger.info("Feedback loop initialized")
    
    def record_feedback(self, assessment, admin_label: str, features: torch.Tensor):
        """Record human feedback for model improvement"""
        
        feedback = {
            'timestamp': datetime.now().isoformat(),
            'file_path': assessment.file_path,
            'predicted_score': assessment.threat_score,
            'predicted_level': assessment.threat_level,
            'admin_label': admin_label,
            'features': features.cpu().numpy() if isinstance(features, torch.Tensor) else features,
            'is_zero_day': assessment.is_zero_day
        }
        
        if admin_label == "benign" and assessment.threat_level in ["HIGH", "CRITICAL"]:
            self.false_positives.append(feedback)
            logger.warning(f"False positive recorded: {assessment.file_path}")
        elif admin_label == "malware" and assessment.threat_level == "BENIGN":
            self.false_negatives.append(feedback)
            logger.critical(f"False negative recorded: {assessment.file_path}")
        else:
            self.confirmed_threats.append(feedback)
        
        label = 0 if admin_label == "benign" else 1
        self.learning_buffer.append((features, label))
        
        if len(self.learning_buffer) >= self.buffer_threshold:
            self._trigger_online_learning()
    
    def _trigger_online_learning(self):
        """Fine-tune models with accumulated feedback"""
        
        if not self.learning_buffer:
            return
        
        logger.info(f"Starting online learning with {len(self.learning_buffer)} samples")
        
        try:
            features_list = [f for f, _ in self.learning_buffer]
            labels_list = [l for _, l in self.learning_buffer]
            
            features_tensor = torch.stack(features_list).to(self.device)
            labels_tensor = torch.tensor(labels_list, dtype=torch.long).to(self.device)
            
            dataset = TensorDataset(features_tensor, labels_tensor)
            loader = DataLoader(dataset, batch_size=16, shuffle=True)
            
            transformer = self.models.get('transformer')
            if transformer is not None:
                transformer.train()
                
                # Small learning rate to prevent catastrophic forgetting
                optimizer = optim.Adam(transformer.parameters(), lr=1e-5)
                
                for epoch in range(5):
                    for features, labels in loader:
                        optimizer.zero_grad()
                        
                        logits, threat_scores, _ = transformer(features)
                        
                        cls_loss = F.cross_entropy(logits, labels)
                        score_loss = F.binary_cross_entropy(
                            threat_scores.squeeze(),
                            labels.float()
                        )
                        loss = cls_loss + 0.5 * score_loss
                        
                        loss.backward()
                        optimizer.step()
                
                transformer.eval()
                
                version = len(self.model_versions) + 1
                model_path = f"transformer_v{version}.pth"
                torch.save({
                    'version': version,
                    'timestamp': datetime.now().isoformat(),
                    'model_state_dict': transformer.state_dict(),
                }, model_path)
                
                self.model_versions.append(model_path)
                logger.info(f"Model updated: {model_path}")
            
            self.learning_buffer.clear()
            
        except Exception as e:
            logger.error(f"Online learning failed: {e}")
    
    def get_stats(self) -> Dict[str, int]:
        """Get feedback statistics"""
        return {
            'false_positives': len(self.false_positives),
            'false_negatives': len(self.false_negatives),
            'confirmed_threats': len(self.confirmed_threats),
            'pending_updates': len(self.learning_buffer),
            'model_versions': len(self.model_versions)
        }
    
    def get_false_positive_rate(self) -> float:
        """Calculate FPR"""
        total = len(self.false_positives) + len(self.confirmed_threats)
        return len(self.false_positives) / total if total > 0 else 0.0

# ═══════════════════════════════════════════════════════════════════════════
# STAGE 10: COMPLETE SYSTEM ORCHESTRATION
# ═══════════════════════════════════════════════════════════════════════════

class ZenithNeuralDefenseSystem:
    """Master orchestration integrating all components"""
    
    def __init__(self, config=None):
        from neural_defense_core import ZenithConfig
        from neural_defense_response import ThreatResponseEngine
        
        self.config = config or ZenithConfig()
        
        logger.info("="*80)
        logger.info("ZENITH NEURAL DEFENSE SYSTEM v3.0 - INITIALIZING")
        logger.info("="*80)
        
        self.inference_engine = None
        self.response_engine = ThreatResponseEngine()
        self.feedback_loop = None
        
        self.scan_queue = queue.Queue(maxsize=self.config.MAX_CONCURRENT_SCANS)
        
        self.is_running = False
        self.total_scans = 0
        self.threats_detected = 0
        self.threats_blocked = 0
        
        logger.info("System components initialized")
    
    def initialize_models(self, transformer_path: str = 'transformer_best.pth',
                         vae_path: str = 'vae_best.pth'):
        """Load trained models into inference engine"""
        
        from neural_defense_response import HeuristicInferenceEngine
        
        logger.info("Loading neural models...")
        
        self.inference_engine = HeuristicInferenceEngine(
            transformer_path=transformer_path,
            vae_path=vae_path,
            config=self.config
        )
        
        self.feedback_loop = FeedbackLoop(
            models={
                'transformer': self.inference_engine.transformer,
                'vae': self.inference_engine.vae,
            },
            config=self.config
        )
        
        logger.info("✓ All models loaded and ready")
    
    def scan_file(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Scan a single file"""
        
        if not self.inference_engine:
            logger.error("Inference engine not initialized")
            return None
        
        try:
            assessment = self.inference_engine.analyze_file(file_path)
            self.total_scans += 1
            
            if assessment.threat_score >= self.config.THREAT_THRESHOLD:
                self.threats_detected += 1
                
                results = self.response_engine.execute_response(assessment)
                
                if any(results.values()):
                    self.threats_blocked += 1
                
                if assessment.threat_level in ["HIGH", "CRITICAL"]:
                    logger.critical(
                        f"THREAT: {file_path} "
                        f"[Score: {assessment.threat_score:.3f}] "
                        f"[Level: {assessment.threat_level}]"
                    )
            
            return assessment.to_dict()
            
        except Exception as e:
            logger.error(f"Scan failed: {e}")
            return None
    
    def submit_feedback(self, file_path: str, admin_label: str):
        """Human feedback for model improvement"""
        
        if not self.inference_engine or not self.feedback_loop:
            logger.error("System not properly initialized")
            return
        
        try:
            features = self.inference_engine.feature_extractor.extract_pe_features(file_path)
            file_hash = self.inference_engine._hash_file(file_path)
            assessment = self.inference_engine.cache.get(file_hash)
            
            if assessment:
                self.feedback_loop.record_feedback(assessment, admin_label, features)
                logger.info(f"Feedback recorded: {file_path} ({admin_label})")
            
        except Exception as e:
            logger.error(f"Feedback submission failed: {e}")
    
    def get_status(self) -> Dict[str, Any]:
        """Get system status"""
        
        status = {
            'system': {
                'running': self.is_running,
                'total_scans': self.total_scans,
                'threats_detected': self.threats_detected,
                'threats_blocked': self.threats_blocked,
            },
            'performance': self.inference_engine.get_performance_stats() if self.inference_engine else {},
            'response': self.response_engine.get_statistics(),
            'feedback': self.feedback_loop.get_stats() if self.feedback_loop else {},
        }
        
        return status
    
    def print_status(self):
        """Print formatted status report"""
        
        status = self.get_status()
        
        print("\n" + "="*80)
        print("ZENITH SYSTEM STATUS")
        print("="*80)
        
        print("\n📊 SCAN STATISTICS:")
        for key, value in status['system'].items():
            print(f"  {key}: {value}")
        
        print("\n⚡ PERFORMANCE:")
        for key, value in status['performance'].items():
            if isinstance(value, float):
                print(f"  {key}: {value:.2f}")
            else:
                print(f"  {key}: {value}")
        
        print("\n🛡️  RESPONSE:")
        for key, value in status['response'].items():
            print(f"  {key}: {value}")
        
        print("\n🔄 FEEDBACK:")
        for key, value in status['feedback'].items():
            print(f"  {key}: {value}")
        
        print("="*80 + "\n")
    
    def start(self):
        """Start the defense system"""
        self.is_running = True
        logger.info("✓ Zenith Defense System ACTIVE")
    
    def stop(self):
        """Stop the defense system"""
        self.is_running = False
        logger.info("✓ Zenith Defense System STOPPED")

# Convenience function
def create_zenith_system(config=None) -> ZenithNeuralDefenseSystem:
    """Create and initialize a Zenith system"""
    system = ZenithNeuralDefenseSystem(config)
    return system
