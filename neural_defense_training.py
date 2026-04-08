"""
═══════════════════════════════════════════════════════════════════════════
ZENITH NEURAL DEFENSE SYSTEM - TRAINING & ANOMALY DETECTION
Stages 5-6: VAE Anomaly Detector & Training Pipeline
═══════════════════════════════════════════════════════════════════════════
"""

import torch
import torch.nn as nn
import torch.nn.functional as F
import torch.optim as optim
from torch.utils.data import Dataset, DataLoader, TensorDataset
import numpy as np
from typing import Dict, List, Tuple, Optional
from pathlib import Path
import logging
from tqdm import tqdm

logger = logging.getLogger(__name__)

# ═══════════════════════════════════════════════════════════════════════════
# STAGE 5: VARIATIONAL AUTOENCODER FOR ZERO-DAY DETECTION
# ═══════════════════════════════════════════════════════════════════════════

class VariationalAutoencoder(nn.Module):
    """VAE for unsupervised zero-day detection"""
    
    def __init__(self, input_dim: int = 4096, latent_dim: int = 64):
        super().__init__()
        
        # Encoder
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 1024),
            nn.BatchNorm1d(1024),
            nn.LeakyReLU(0.2),
            nn.Dropout(0.2),
            
            nn.Linear(1024, 512),
            nn.BatchNorm1d(512),
            nn.LeakyReLU(0.2),
            nn.Dropout(0.2),
            
            nn.Linear(512, 256),
            nn.BatchNorm1d(256),
            nn.LeakyReLU(0.2),
        )
        
        self.fc_mu = nn.Linear(256, latent_dim)
        self.fc_logvar = nn.Linear(256, latent_dim)
        
        # Decoder
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, 256),
            nn.BatchNorm1d(256),
            nn.LeakyReLU(0.2),
            nn.Dropout(0.2),
            
            nn.Linear(256, 512),
            nn.BatchNorm1d(512),
            nn.LeakyReLU(0.2),
            nn.Dropout(0.2),
            
            nn.Linear(512, 1024),
            nn.BatchNorm1d(1024),
            nn.LeakyReLU(0.2),
            
            nn.Linear(1024, input_dim),
            nn.Tanh()
        )
    
    def encode(self, x: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor]:
        h = self.encoder(x)
        mu = self.fc_mu(h)
        logvar = self.fc_logvar(h)
        return mu, logvar
    
    def reparameterize(self, mu: torch.Tensor, logvar: torch.Tensor) -> torch.Tensor:
        std = torch.exp(0.5 * logvar)
        eps = torch.randn_like(std)
        return mu + eps * std
    
    def decode(self, z: torch.Tensor) -> torch.Tensor:
        return self.decoder(z)
    
    def forward(self, x: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        mu, logvar = self.encode(x)
        z = self.reparameterize(mu, logvar)
        reconstruction = self.decode(z)
        return reconstruction, mu, logvar
    
    def compute_anomaly_score(self, x: torch.Tensor) -> torch.Tensor:
        """Compute anomaly score combining reconstruction error + KL divergence"""
        reconstruction, mu, logvar = self.forward(x)
        
        recon_error = F.mse_loss(reconstruction, x, reduction='none').mean(dim=1)
        kl_div = -0.5 * torch.sum(1 + logvar - mu.pow(2) - logvar.exp(), dim=1)
        
        anomaly_score = torch.sigmoid(recon_error + 0.001 * kl_div)
        
        return anomaly_score

def vae_loss(reconstruction: torch.Tensor, x: torch.Tensor, 
             mu: torch.Tensor, logvar: torch.Tensor, beta: float = 0.001) -> torch.Tensor:
    """VAE loss (β-VAE variant)"""
    recon_loss = F.mse_loss(reconstruction, x, reduction='sum')
    kl_loss = -0.5 * torch.sum(1 + logvar - mu.pow(2) - logvar.exp())
    return recon_loss + beta * kl_loss

# ═══════════════════════════════════════════════════════════════════════════
# STAGE 6: TRAINING PIPELINE
# ═══════════════════════════════════════════════════════════════════════════

class ThreatDataset(Dataset):
    """Dataset handler for threat samples"""
    
    def __init__(self, features: np.ndarray, labels: np.ndarray, augment: bool = False):
        self.features = torch.from_numpy(features).float()
        self.labels = torch.from_numpy(labels).long()
        self.augment = augment
    
    def __len__(self):
        return len(self.features)
    
    def __getitem__(self, idx):
        features = self.features[idx]
        label = self.labels[idx]
        
        if self.augment and label == 1:
            noise = torch.randn_like(features) * 0.05
            features = features + noise
            features = torch.clamp(features, 0, 1)
        
        return features, label

class ZenithTrainingPipeline:
    """Production-grade training pipeline"""
    
    def __init__(self, config=None):
        from neural_defense_core import ZenithConfig, ZenithMalwareTransformer
        
        self.config = config or ZenithConfig()
        self.device = torch.device(self.config.DEVICE)
        
        self.transformer = ZenithMalwareTransformer().to(self.device)
        self.vae = VariationalAutoencoder().to(self.device)
        
        self.transformer_optimizer = optim.AdamW(
            self.transformer.parameters(),
            lr=1e-4,
            weight_decay=1e-5
        )
        
        self.vae_optimizer = optim.Adam(
            self.vae.parameters(),
            lr=5e-5
        )
        
        self.global_step = 0
        
        logger.info("Training pipeline initialized")
    
    def train_transformer(self, train_loader: DataLoader, val_loader: DataLoader, 
                         epochs: int = 50) -> float:
        """Train transformer malware detector"""
        
        logger.info(f"Starting transformer training for {epochs} epochs")
        
        best_auc = 0.0
        patience = 10
        patience_counter = 0
        
        for epoch in range(epochs):
            self.transformer.train()
            train_loss = 0.0
            
            pbar = tqdm(train_loader, desc=f"Epoch {epoch+1}/{epochs}")
            for features, labels in pbar:
                features = features.to(self.device)
                labels = labels.to(self.device)
                
                self.transformer_optimizer.zero_grad()
                
                logits, threat_scores, _ = self.transformer(features)
                
                cls_loss = F.cross_entropy(logits, labels)
                score_loss = F.binary_cross_entropy(threat_scores.squeeze(), labels.float())
                loss = cls_loss + 0.5 * score_loss
                
                loss.backward()
                torch.nn.utils.clip_grad_norm_(self.transformer.parameters(), 1.0)
                self.transformer_optimizer.step()
                
                train_loss += loss.item()
                pbar.set_postfix({'loss': f'{loss.item():.4f}'})
                
                self.global_step += 1
            
            logger.info(f"Epoch {epoch+1}: Loss={train_loss/len(train_loader):.4f}")
            
            # Validation
            val_loss = self._validate_transformer(val_loader)
            logger.info(f"  Val Loss: {val_loss:.4f}")
            
            if val_loss < best_auc or best_auc == 0:
                best_auc = val_loss
                patience_counter = 0
                torch.save(self.transformer.state_dict(), 'transformer_best.pth')
            else:
                patience_counter += 1
                if patience_counter >= patience:
                    logger.info(f"Early stopping after {epoch+1} epochs")
                    break
        
        return best_auc
    
    def _validate_transformer(self, val_loader: DataLoader) -> float:
        """Validate transformer"""
        self.transformer.eval()
        val_loss = 0.0
        
        with torch.no_grad():
            for features, labels in val_loader:
                features = features.to(self.device)
                labels = labels.to(self.device)
                
                logits, threat_scores, _ = self.transformer(features)
                
                cls_loss = F.cross_entropy(logits, labels, reduction='sum')
                score_loss = F.binary_cross_entropy(threat_scores.squeeze(), labels.float(), 
                                                   reduction='sum')
                val_loss += cls_loss + 0.5 * score_loss
        
        return val_loss / len(val_loader.dataset)
    
    def train_vae(self, train_loader: DataLoader, epochs: int = 30) -> float:
        """Train VAE on benign samples only"""
        
        logger.info(f"Starting VAE training for {epochs} epochs")
        
        best_loss = float('inf')
        
        for epoch in range(epochs):
            self.vae.train()
            epoch_loss = 0.0
            
            pbar = tqdm(train_loader, desc=f"VAE Epoch {epoch+1}/{epochs}")
            for features, _ in pbar:
                features = features.to(self.device)
                
                self.vae_optimizer.zero_grad()
                
                reconstruction, mu, logvar = self.vae(features)
                loss = vae_loss(reconstruction, features, mu, logvar)
                
                loss.backward()
                self.vae_optimizer.step()
                
                epoch_loss += loss.item()
                pbar.set_postfix({'loss': f'{loss.item():.4f}'})
            
            avg_loss = epoch_loss / len(train_loader)
            logger.info(f"Epoch {epoch+1}: Loss={avg_loss:.4f}")
            
            if avg_loss < best_loss:
                best_loss = avg_loss
                torch.save(self.vae.state_dict(), 'vae_best.pth')
        
        return best_loss
    
    def save_models(self, model_dir: str = 'models/'):
        """Save trained models"""
        Path(model_dir).mkdir(exist_ok=True)
        
        torch.save(self.transformer.state_dict(), f'{model_dir}/transformer.pth')
        torch.save(self.vae.state_dict(), f'{model_dir}/vae.pth')
        
        logger.info(f"Models saved to {model_dir}")
    
    def load_models(self, model_dir: str = 'models/'):
        """Load saved models"""
        transformer_path = f'{model_dir}/transformer.pth'
        vae_path = f'{model_dir}/vae.pth'
        
        if Path(transformer_path).exists():
            self.transformer.load_state_dict(torch.load(transformer_path, map_location=self.device))
            logger.info("Transformer loaded")
        
        if Path(vae_path).exists():
            self.vae.load_state_dict(torch.load(vae_path, map_location=self.device))
            logger.info("VAE loaded")
