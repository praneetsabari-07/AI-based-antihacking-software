"""
═══════════════════════════════════════════════════════════════════════════
ZENITH NEURAL DEFENSE SYSTEM - CORE COMPONENTS
Stages 1-4: Configuration, Feature Extraction, Architecture
═══════════════════════════════════════════════════════════════════════════
"""

import torch
import torch.nn as nn
import torch.nn.functional as F
import numpy as np
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass
from enum import Enum
import logging
import hashlib
import json
from pathlib import Path
from datetime import datetime

# ═══════════════════════════════════════════════════════════════════════════
# STAGE 1: SYSTEM CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════

class ThreatLevel(Enum):
    """Threat classification levels"""
    BENIGN = 0
    SUSPICIOUS = 1
    MODERATE = 2
    HIGH = 3
    CRITICAL = 4
    ZERO_DAY = 5

@dataclass
class ZenithConfig:
    """System configuration for neural defense"""
    
    # Neural Architecture
    FEATURE_DIM: int = 4096
    EMBEDDING_DIM: int = 512
    NUM_ATTENTION_HEADS: int = 16
    NUM_TRANSFORMER_LAYERS: int = 12
    LSTM_HIDDEN_DIM: int = 256
    
    # Thresholds
    THREAT_THRESHOLD: float = 0.85
    CRITICAL_THRESHOLD: float = 0.95
    ANOMALY_THRESHOLD: float = 2.5
    
    # Performance
    MAX_CONCURRENT_SCANS: int = 1000
    INFERENCE_TIMEOUT: float = 0.1
    CACHE_SIZE: int = 10000
    BATCH_SIZE: int = 128
    
    # Device
    DEVICE: str = "cuda" if torch.cuda.is_available() else "cpu"
    MIXED_PRECISION: bool = True

# ═══════════════════════════════════════════════════════════════════════════
# STAGE 2: ADVANCED FEATURE EXTRACTION
# ═══════════════════════════════════════════════════════════════════════════

class AdvancedFeatureExtractor:
    """Extract multi-dimensional features from binary files and network packets"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.feature_cache = {}
    
    def extract_pe_features(self, file_path: str) -> torch.Tensor:
        """Extract 4096-dimensional features from PE file"""
        try:
            with open(file_path, 'rb') as f:
                file_bytes = f.read()
            
            if len(file_bytes) == 0:
                self.logger.warning(f"Empty file: {file_bytes}")
                return torch.zeros(4096, dtype=torch.float32)
            
            features = np.zeros(4096, dtype=np.float32)
            idx = 0
            
            # PE Header Analysis (256 features)
            if len(file_bytes) >= 64:
                features[idx:idx+2] = np.frombuffer(file_bytes[0:2], dtype=np.uint8) / 255.0
                idx += 2
                
                pe_offset = int.from_bytes(file_bytes[60:64], byteorder='little')
                features[idx] = min(pe_offset / 65536.0, 1.0)
                idx += 1
                
                if pe_offset + 24 < len(file_bytes):
                    machine = int.from_bytes(file_bytes[pe_offset+4:pe_offset+6], byteorder='little')
                    features[idx] = machine / 65535.0
                    idx += 1
                    
                    num_sections = int.from_bytes(file_bytes[pe_offset+6:pe_offset+8], byteorder='little')
                    features[idx] = min(num_sections / 20.0, 1.0)
                    idx += 1
                    
                    characteristics = int.from_bytes(file_bytes[pe_offset+22:pe_offset+24], byteorder='little')
                    for bit in range(16):
                        features[idx] = float((characteristics >> bit) & 1)
                        idx += 1
                else:
                    self.logger.debug(f"PE header truncated at offset {pe_offset}")
            
            # Entropy Analysis (256 features)
            chunk_size = max(len(file_bytes) // 256, 1)
            for i in range(256):
                start = i * chunk_size
                end = min(start + chunk_size, len(file_bytes))
                if start < len(file_bytes):
                    chunk = file_bytes[start:end]
                    features[idx] = self._calculate_entropy(chunk)
                idx += 1
            
            # N-gram Analysis (1024 features)
            ngram_counts = {}
            max_bytes = min(len(file_bytes), 100000)
            for i in range(max_bytes - 1):
                ngram = file_bytes[i:i+2]
                ngram_hash = int.from_bytes(ngram, byteorder='big') % 1024
                ngram_counts[ngram_hash] = ngram_counts.get(ngram_hash, 0) + 1
            
            max_count = max(ngram_counts.values()) if ngram_counts else 1
            for i in range(1024):
                features[idx] = ngram_counts.get(i, 0) / max_count
                idx += 1
            
            # Opcode Distribution (512 features)
            opcode_histogram = np.zeros(256)
            instruction_bytes = file_bytes[:min(len(file_bytes), 50000)]
            for byte in instruction_bytes:
                opcode_histogram[byte] += 1
            
            opcode_histogram = opcode_histogram / (len(instruction_bytes) + 1)
            features[idx:idx+256] = opcode_histogram
            idx += 256
            
            # Opcode bigrams
            for i in range(min(256, len(instruction_bytes) - 1)):
                bigram_idx = (instruction_bytes[i] + instruction_bytes[i+1]) % 256
                features[idx + bigram_idx % 256] += 1
            features[idx:idx+256] /= max(features[idx:idx+256].sum(), 1)
            idx += 256
            
            # String patterns and hash (remaining)
            strings = self._extract_strings(file_bytes)
            md5 = hashlib.md5(file_bytes).digest()
            sha256 = hashlib.sha256(file_bytes[:10000]).digest()
            
            hash_features = np.frombuffer(md5 + sha256[:16], dtype=np.uint8) / 255.0
            fill_size = min(len(hash_features), 4096 - idx)
            features[idx:idx+fill_size] = hash_features[:fill_size]
            
            return torch.from_numpy(features).float()
            
        except Exception as e:
            self.logger.error(f"Feature extraction failed: {e}")
            return torch.zeros(4096, dtype=torch.float32)
    
    def extract_network_features(self, packets: List[bytes]) -> torch.Tensor:
        """Extract sequential features from network packets"""
        if not packets:
            return torch.zeros((100, 256), dtype=torch.float32)
        
        max_len = 100
        feature_per_packet = 256
        features = np.zeros((max_len, feature_per_packet), dtype=np.float32)
        
        for i, packet in enumerate(packets[:max_len]):
            idx = 0
            features[i, idx] = min(len(packet) / 1500.0, 1.0)
            idx += 1
            
            if len(packet) > 40:
                features[i, idx:idx+10] = np.frombuffer(packet[:10], dtype=np.uint8) / 255.0
                idx += 10
                
                entropy = self._calculate_entropy(packet[40:])
                features[i, idx] = entropy
                idx += 1
        
        return torch.from_numpy(features).float()
    
    @staticmethod
    def _calculate_entropy(data: bytes) -> float:
        """Calculate Shannon entropy"""
        if len(data) == 0:
            return 0.0
        byte_counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
        probs = byte_counts[byte_counts > 0] / len(data)
        entropy = -np.sum(probs * np.log2(probs))
        return min(entropy / 8.0, 1.0)
    
    @staticmethod
    def _extract_strings(data: bytes, min_len: int = 4) -> List[str]:
        """Extract printable strings from binary"""
        strings = []
        current = []
        for byte in data:
            if 32 <= byte <= 126:
                current.append(chr(byte))
            else:
                if len(current) >= min_len:
                    strings.append(''.join(current))
                current = []
        return strings[:1000]

# ═══════════════════════════════════════════════════════════════════════════
# STAGE 3: TRANSFORMER ARCHITECTURE
# ═══════════════════════════════════════════════════════════════════════════

class MultiHeadSelfAttention(nn.Module):
    """Multi-head self-attention mechanism"""
    
    def __init__(self, embed_dim: int, num_heads: int, dropout: float = 0.1):
        super().__init__()
        self.embed_dim = embed_dim
        self.num_heads = num_heads
        self.head_dim = embed_dim // num_heads
        self.scale = self.head_dim ** -0.5
        
        self.qkv_proj = nn.Linear(embed_dim, 3 * embed_dim, bias=False)
        self.out_proj = nn.Linear(embed_dim, embed_dim)
        self.dropout = nn.Dropout(dropout)
    
    def forward(self, x: torch.Tensor, mask: Optional[torch.Tensor] = None) -> torch.Tensor:
        batch_size, seq_len, _ = x.shape
        
        qkv = self.qkv_proj(x).reshape(batch_size, seq_len, 3, self.num_heads, self.head_dim)
        qkv = qkv.permute(2, 0, 3, 1, 4)
        q, k, v = qkv[0], qkv[1], qkv[2]
        
        attn_scores = (q @ k.transpose(-2, -1)) * self.scale
        if mask is not None:
            attn_scores = attn_scores.masked_fill(mask == 0, float('-inf'))
        
        attn_probs = F.softmax(attn_scores, dim=-1)
        attn_probs = self.dropout(attn_probs)
        
        out = (attn_probs @ v).transpose(1, 2).reshape(batch_size, seq_len, self.embed_dim)
        out = self.out_proj(out)
        
        return out

class TransformerEncoderLayer(nn.Module):
    """Single transformer encoder layer"""
    
    def __init__(self, embed_dim: int, num_heads: int, ff_dim: int, dropout: float = 0.1):
        super().__init__()
        
        self.self_attn = MultiHeadSelfAttention(embed_dim, num_heads, dropout)
        self.norm1 = nn.LayerNorm(embed_dim)
        
        self.ff = nn.Sequential(
            nn.Linear(embed_dim, ff_dim),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(ff_dim, embed_dim),
            nn.Dropout(dropout)
        )
        self.norm2 = nn.LayerNorm(embed_dim)
    
    def forward(self, x: torch.Tensor, mask: Optional[torch.Tensor] = None) -> torch.Tensor:
        x = x + self.self_attn(self.norm1(x), mask)
        x = x + self.ff(self.norm2(x))
        return x

class ZenithMalwareTransformer(nn.Module):
    """Transformer-based malware detector"""
    
    def __init__(self, num_classes: int = 2, config: Optional[ZenithConfig] = None):
        super().__init__()
        self.config = config or ZenithConfig()
        
        self.feature_projection = nn.Sequential(
            nn.Linear(self.config.FEATURE_DIM, self.config.EMBEDDING_DIM),
            nn.LayerNorm(self.config.EMBEDDING_DIM),
            nn.Dropout(0.1)
        )
        
        self.pos_encoding = nn.Parameter(torch.randn(1, 1000, self.config.EMBEDDING_DIM) * 0.02)
        
        self.transformer_layers = nn.ModuleList([
            TransformerEncoderLayer(
                embed_dim=self.config.EMBEDDING_DIM,
                num_heads=self.config.NUM_ATTENTION_HEADS,
                ff_dim=self.config.EMBEDDING_DIM * 4,
                dropout=0.1
            )
            for _ in range(self.config.NUM_TRANSFORMER_LAYERS)
        ])
        
        self.norm = nn.LayerNorm(self.config.EMBEDDING_DIM)
        
        self.threat_classifier = nn.Sequential(
            nn.Linear(self.config.EMBEDDING_DIM, 256),
            nn.GELU(),
            nn.Dropout(0.1),
            nn.Linear(256, num_classes)
        )
        
        self.threat_scorer = nn.Sequential(
            nn.Linear(self.config.EMBEDDING_DIM, 128),
            nn.GELU(),
            nn.Dropout(0.1),
            nn.Linear(128, 1),
            nn.Sigmoid()
        )
    
    def forward(self, x: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor, Optional[torch.Tensor]]:
        if x.dim() not in (2, 3):
            raise ValueError(f"Expected 2D or 3D input, got shape {x.shape}")
        
        if x.dim() == 2:
            x = x.unsqueeze(1)
        
        batch_size, seq_len, _ = x.shape
        
        x = self.feature_projection(x)
        x = x + self.pos_encoding[:, :seq_len, :]
        
        for layer in self.transformer_layers:
            x = layer(x)
        
        x = self.norm(x)
        x_pooled = x.mean(dim=1)
        
        logits = self.threat_classifier(x_pooled)
        threat_score = self.threat_scorer(x_pooled)
        
        return logits, threat_score, None

# ═══════════════════════════════════════════════════════════════════════════
# STAGE 4: LSTM NETWORK ANALYZER
# ═══════════════════════════════════════════════════════════════════════════

class BidirectionalLSTMAnalyzer(nn.Module):
    """BiLSTM for sequential network traffic analysis"""
    
    def __init__(self, input_dim: int = 256, hidden_dim: int = 256, num_layers: int = 3):
        super().__init__()
        
        self.lstm = nn.LSTM(
            input_size=input_dim,
            hidden_size=hidden_dim,
            num_layers=num_layers,
            batch_first=True,
            bidirectional=True,
            dropout=0.2 if num_layers > 1 else 0
        )
        
        self.attention = nn.Sequential(
            nn.Linear(hidden_dim * 2, 128),
            nn.Tanh(),
            nn.Linear(128, 1)
        )
        
        self.classifier = nn.Sequential(
            nn.Linear(hidden_dim * 2, 256),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(256, 64),
            nn.ReLU(),
            nn.Linear(64, 6)
        )
        
        self.threat_scorer = nn.Sequential(
            nn.Linear(hidden_dim * 2, 64),
            nn.ReLU(),
            nn.Linear(64, 1),
            nn.Sigmoid()
        )
    
    def forward(self, x: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor]:
        if x.dim() != 3:
            raise ValueError(f"LSTM expects 3D input (batch, seq, feature), got {x.shape}")
        
        lstm_out, _ = self.lstm(x)
        
        attn_weights = F.softmax(self.attention(lstm_out), dim=1)
        attended = torch.sum(attn_weights * lstm_out, dim=1)
        
        logits = self.classifier(attended)
        threat_score = self.threat_scorer(attended)
        
        return logits, threat_score

# Utility function for device management
def get_device(config: Optional[ZenithConfig] = None) -> torch.device:
    """Get appropriate device (GPU/CPU)"""
    cfg = config or ZenithConfig()
    return torch.device(cfg.DEVICE)

logger = logging.getLogger(__name__)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s'
)
