"""
Anomaly Detection Module
- Autoencoder-based reconstruction error
- Statistical anomaly detection (Z-score, IQR)
- Zero-day attack detection
"""
import numpy as np
from scipy import stats
from typing import Dict
import random


class AnomalyDetector:
    """Autoencoder + Statistical anomaly detection"""
    
    def __init__(self, latent_dim=8, threshold=0.35):
        self.latent_dim = latent_dim
        self.threshold = threshold
        self._init_autoencoder()
        self.baseline_stats = self._compute_baseline()
    
    def _init_autoencoder(self):
        """Initialize autoencoder weights (encoder + decoder)"""
        input_dim = 15
        self.encoder_W1 = np.random.randn(input_dim, 32) * 0.1
        self.encoder_W2 = np.random.randn(32, self.latent_dim) * 0.1
        self.decoder_W1 = np.random.randn(self.latent_dim, 32) * 0.1
        self.decoder_W2 = np.random.randn(32, input_dim) * 0.1
    
    def _compute_baseline(self):
        """Compute baseline statistics from normal traffic"""
        np.random.seed(42)
        normal_samples = np.random.randn(1000, 15) * 0.3
        return {
            'mean': np.mean(normal_samples, axis=0),
            'std': np.std(normal_samples, axis=0) + 1e-8,
            'q1': np.percentile(normal_samples, 25, axis=0),
            'q3': np.percentile(normal_samples, 75, axis=0)
        }
    
    def relu(self, x):
        return np.maximum(0, x)
    
    def encode(self, x):
        h = self.relu(np.dot(x, self.encoder_W1))
        return self.relu(np.dot(h, self.encoder_W2))
    
    def decode(self, z):
        h = self.relu(np.dot(z, self.decoder_W1))
        return np.dot(h, self.decoder_W2)
    
    def autoencoder_detect(self, features: np.ndarray) -> Dict:
        """Detect anomalies using reconstruction error"""
        z = self.encode(features)
        reconstructed = self.decode(z)
        
        reconstruction_error = float(np.mean((features - reconstructed) ** 2))
        is_anomaly = reconstruction_error > self.threshold
        
        # Per-feature errors
        feature_errors = list((features - reconstructed) ** 2)
        
        return {
            "reconstruction_error": float(reconstruction_error),
            "threshold": self.threshold,
            "is_anomaly": bool(is_anomaly),
            "anomaly_score": float(min(1.0, reconstruction_error / self.threshold)),
            "latent_representation": z.tolist()[:4],
            "worst_features": int(np.argmax(feature_errors))
        }
    
    def statistical_detect(self, features: np.ndarray) -> Dict:
        """Statistical anomaly detection using Z-score and IQR"""
        z_scores = np.abs((features - self.baseline_stats['mean']) / self.baseline_stats['std'])
        max_zscore = float(np.max(z_scores))
        mean_zscore = float(np.mean(z_scores))
        
        # IQR-based
        iqr = self.baseline_stats['q3'] - self.baseline_stats['q1']
        iqr_outliers = np.sum((features < self.baseline_stats['q1'] - 1.5 * iqr) | 
                               (features > self.baseline_stats['q3'] + 1.5 * iqr))
        
        is_anomaly = max_zscore > 3.0 or iqr_outliers > 3
        
        return {
            "max_zscore": float(max_zscore),
            "mean_zscore": float(mean_zscore),
            "iqr_outliers": int(iqr_outliers),
            "is_anomaly": bool(is_anomaly),
            "method": "z-score + IQR"
        }
    
    def detect(self, features: np.ndarray) -> Dict:
        """Combined anomaly detection"""
        ae_result = self.autoencoder_detect(features)
        stat_result = self.statistical_detect(features)
        
        combined_score = (ae_result['anomaly_score'] * 0.6 + 
                         min(1.0, stat_result['max_zscore'] / 5) * 0.4)
        
        # Zero-day: high reconstruction error + statistical anomaly
        is_zero_day = ae_result['is_anomaly'] and stat_result['is_anomaly']
        
        return {
            "reconstruction_error": ae_result['reconstruction_error'],
            "autoencoder": ae_result,
            "statistical": stat_result,
            "combined_anomaly_score": float(combined_score),
            "is_anomaly": bool(ae_result['is_anomaly'] or stat_result['is_anomaly']),
            "is_zero_day": bool(is_zero_day),
            "statistical_zscore": stat_result['max_zscore']
        }


class ThreatScorer:
    """Compute composite threat score 0-100"""
    
    WEIGHTS = {
        "layer1_signature": 0.30,
        "layer2_ml": 0.35,
        "layer3_transformer": 0.20,
        "anomaly": 0.15
    }
    
    def compute(self, layer1: Dict, layer2: Dict, layer3: Dict, anomaly: Dict) -> float:
        score = 0.0
        
        # Layer 1: Signature
        if layer1.get('matched'):
            score += self.WEIGHTS['layer1_signature'] * layer1.get('confidence', 0.8) * 100
        
        # Layer 2: ML
        ml_prob = layer2.get('ensemble_score', 0) if layer2.get('prediction') == 'ATTACK' else 0
        score += self.WEIGHTS['layer2_ml'] * ml_prob * 100
        
        # Layer 3: Transformer
        score += self.WEIGHTS['layer3_transformer'] * layer3.get('anomaly_score', 0) * 100
        
        # Anomaly
        score += self.WEIGHTS['anomaly'] * anomaly.get('combined_anomaly_score', 0) * 100
        
        # Boost for zero-day
        if anomaly.get('is_zero_day'):
            score = min(100, score + 15)
        
        return float(np.clip(score, 0, 100))


class ProtocolAnalyzer:
    """TCP/UDP/ICMP protocol-specific analysis"""
    
    def analyze(self, packet) -> Dict:
        protocol = getattr(packet, 'protocol', 'TCP')
        src_port = getattr(packet, 'src_port', 0)
        dst_port = getattr(packet, 'dst_port', 0)
        flags = getattr(packet, 'flags', '')
        
        result = {
            "protocol": protocol,
            "risk_level": "low",
            "observations": []
        }
        
        if protocol == 'TCP':
            result.update(self._analyze_tcp(flags, src_port, dst_port))
        elif protocol == 'UDP':
            result.update(self._analyze_udp(src_port, dst_port))
        elif protocol == 'ICMP':
            result.update(self._analyze_icmp())
        
        return result
    
    def _analyze_tcp(self, flags, src_port, dst_port) -> Dict:
        obs = []
        risk = "low"
        
        if flags == 'SYN':
            obs.append("SYN packet - possible SYN flood or port scan")
            risk = "medium"
        elif flags == 'RST':
            obs.append("RST packet - connection reset, possible scan response")
        elif flags == 'FIN':
            obs.append("FIN packet - connection termination")
        
        if dst_port == 22:
            obs.append("SSH traffic - monitor for brute force")
            risk = "medium"
        elif dst_port == 3306 or dst_port == 5432:
            obs.append("Database port access - SQLi risk")
            risk = "high"
        elif dst_port == 80 or dst_port == 443:
            obs.append("Web traffic - standard HTTP/HTTPS")
        
        return {"tcp_flags": flags, "risk_level": risk, "observations": obs}
    
    def _analyze_udp(self, src_port, dst_port) -> Dict:
        obs = []
        risk = "low"
        
        if dst_port == 53:
            obs.append("DNS traffic - monitor for DNS tunneling")
        elif dst_port == 161:
            obs.append("SNMP traffic - network management protocol")
            risk = "medium"
        elif src_port == dst_port and src_port > 1024:
            obs.append("Possible UDP reflection attack pattern")
            risk = "high"
        
        return {"risk_level": risk, "observations": obs}
    
    def _analyze_icmp(self) -> Dict:
        obs = ["ICMP packet - monitor volume for flood detection"]
        return {"risk_level": "low", "observations": obs}
