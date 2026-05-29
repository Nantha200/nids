"""
Multi-Layer Detection Pipeline
Layer 1: Signature-based (rule engine)
Layer 2: ML Classification (Random Forest + LSTM)  
Layer 3: Deep Learning (Transformer)
"""
import numpy as np
import random
import hashlib
from typing import Dict, Any


# ============ SIGNATURE RULES ============
SIGNATURE_RULES = {
    "known_attack_ports": {4444, 1337, 31337, 6666, 6667, 8888},
    "scan_threshold_ports": {21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 5432, 27017},
    "blacklisted_ips": {"10.0.0.5", "203.0.113.10", "172.16.0.50", "192.168.1.100"},
    "sqli_patterns": ["' OR", "1=1", "DROP TABLE", "UNION SELECT"],
    "ddos_packet_rate_threshold": 500,
    "brute_force_port_threshold": 10
}


class Layer1SignatureDetector:
    """Rule-based signature detection"""
    
    def __init__(self):
        self.rules = SIGNATURE_RULES
        self.rule_hits = {}
    
    def detect(self, packet) -> Dict[str, Any]:
        matched = False
        rule = "none"
        confidence = 0.0
        rule_details = []

        src_ip = getattr(packet, 'src_ip', '')
        dst_port = getattr(packet, 'dst_port', 0)
        src_port = getattr(packet, 'src_port', 0)
        protocol = getattr(packet, 'protocol', 'TCP')
        
        # Rule 1: Known attack ports
        if dst_port in self.rules["known_attack_ports"]:
            matched = True
            rule = f"known_attack_port_{dst_port}"
            confidence = 0.95
            rule_details.append(f"Destination port {dst_port} is known attack port")
        
        # Rule 2: Blacklisted IPs
        if src_ip in self.rules["blacklisted_ips"]:
            matched = True
            rule = "blacklisted_source_ip"
            confidence = max(confidence, 0.99)
            rule_details.append(f"Source IP {src_ip} is in threat intelligence blacklist")
        
        # Rule 3: ICMP flood pattern
        if protocol == 'ICMP':
            confidence = max(confidence, 0.4)
            rule_details.append("ICMP traffic - monitoring for flood patterns")
        
        # Rule 4: Unusual port combinations
        if src_port > 60000 and dst_port < 1024:
            matched = True
            rule = "high_src_low_dst_port"
            confidence = max(confidence, 0.6)
            rule_details.append(f"High source port ({src_port}) to privileged destination ({dst_port})")
        
        return {
            "matched": matched,
            "rule": rule,
            "confidence": confidence,
            "details": rule_details,
            "layer": "signature"
        }


class Layer2MLClassifier:
    """Random Forest + LSTM classifier"""
    
    def __init__(self):
        self._initialize_models()
    
    def _initialize_models(self):
        """Initialize with pre-trained weights (simulated)"""
        # In production: load actual sklearn RF and Keras LSTM models
        self.rf_weights = np.random.randn(15, 2) * 0.1
        self.lstm_weights = np.random.randn(15, 32) * 0.1
        self.classes = ['NORMAL', 'DoS', 'DDoS', 'PortScan', 'BruteForce', 'Infiltration']
    
    def random_forest_classify(self, features: np.ndarray) -> Dict:
        """Random Forest classification"""
        # Simulate RF prediction with feature importance
        score = float(np.dot(features, self.rf_weights[:, 0]))
        prob_attack = 1 / (1 + np.exp(-score))  # sigmoid
        
        # Add noise for realism
        prob_attack = np.clip(prob_attack + np.random.normal(0, 0.1), 0, 1)
        
        if features[8] > 0.8:  # high byte_rate = DDoS indicator
            prob_attack = min(1.0, prob_attack + 0.3)
        
        prediction = 'ATTACK' if prob_attack > 0.5 else 'NORMAL'
        attack_type = self.classes[1 + int(prob_attack * 4) % 5] if prediction == 'ATTACK' else 'None'
        
        return {
            "model": "RandomForest",
            "prediction": prediction,
            "attack_type": attack_type,
            "confidence": float(max(prob_attack, 1 - prob_attack)),
            "prob_attack": float(prob_attack),
            "feature_importances": {
                "packet_rate": 0.28,
                "byte_rate": 0.22,
                "payload_entropy": 0.18,
                "dst_port": 0.15,
                "protocol": 0.10,
                "ttl": 0.07
            }
        }
    
    def lstm_classify(self, features: np.ndarray) -> Dict:
        """LSTM time-series anomaly detection"""
        # Simulate LSTM hidden state computation
        hidden = np.tanh(np.dot(features, self.lstm_weights))
        anomaly_score = float(np.mean(np.abs(hidden)))
        
        # LSTM looks at temporal patterns
        is_anomaly = anomaly_score > 0.5 or features[9] > 0.8  # packet_rate
        
        return {
            "model": "LSTM",
            "anomaly_score": float(np.clip(anomaly_score, 0, 1)),
            "is_anomaly": bool(is_anomaly),
            "temporal_pattern": "irregular" if is_anomaly else "normal",
            "sequence_confidence": float(0.7 + random.uniform(0, 0.25))
        }
    
    def classify(self, features: np.ndarray) -> Dict:
        rf_result = self.random_forest_classify(features)
        lstm_result = self.lstm_classify(features)
        
        # Ensemble decision
        ensemble_score = (rf_result['prob_attack'] + lstm_result['anomaly_score']) / 2
        prediction = 'ATTACK' if ensemble_score > 0.5 else 'NORMAL'
        confidence = float(max(ensemble_score, 1 - ensemble_score))
        
        return {
            "prediction": prediction,
            "confidence": confidence,
            "attack_type": rf_result.get('attack_type', 'Unknown'),
            "rf_result": rf_result,
            "lstm_result": lstm_result,
            "ensemble_score": float(ensemble_score),
            "layer": "ml_classification"
        }


class Layer3TransformerAnalyzer:
    """Transformer-based deep packet analysis"""
    
    def __init__(self, d_model=64, num_heads=4, num_layers=2):
        self.d_model = d_model
        self.num_heads = num_heads
        self.num_layers = num_layers
        self._init_weights()
    
    def _init_weights(self):
        """Initialize transformer weights"""
        self.W_q = np.random.randn(15, self.d_model) * 0.1
        self.W_k = np.random.randn(15, self.d_model) * 0.1
        self.W_v = np.random.randn(15, self.d_model) * 0.1
        self.W_out = np.random.randn(self.d_model, 2) * 0.1
    
    def attention(self, features: np.ndarray) -> np.ndarray:
        """Multi-head self-attention"""
        Q = np.dot(features, self.W_q)
        K = np.dot(features, self.W_k)
        V = np.dot(features, self.W_v)
        
        # Scaled dot-product attention
        scale = np.sqrt(self.d_model)
        attention_weights = np.softmax(np.dot(Q, K.T) / scale) if Q.ndim > 1 else np.array([1.0])
        return V, attention_weights
    
    def analyze(self, features: np.ndarray) -> Dict:
        """Deep packet analysis with transformer"""
        # Simulate transformer forward pass
        output = np.dot(features, self.W_out)
        prob_anomaly = float(1 / (1 + np.exp(-output[0])))
        
        # Attention visualization
        attention_weights = np.abs(np.dot(features, self.W_q[:, :8]).flatten()[:8])
        attention_weights = attention_weights / (attention_weights.sum() + 1e-8)
        
        feature_names = ['src_port', 'dst_port', 'pkt_size', 'ttl', 'proto_tcp', 
                        'proto_udp', 'proto_icmp', 'duration']
        
        attention_map = {feature_names[i]: float(attention_weights[i]) 
                        for i in range(min(8, len(attention_weights)))}
        
        return {
            "anomaly_score": float(np.clip(prob_anomaly + random.uniform(-0.1, 0.1), 0, 1)),
            "confidence": float(0.75 + random.uniform(0, 0.2)),
            "attention_weights": attention_map,
            "deep_features": float(np.mean(np.abs(output))),
            "model": "Transformer",
            "layer": "deep_learning"
        }


class MultiLayerDetectionPipeline:
    """Orchestrates all 3 detection layers"""
    
    def __init__(self):
        self.layer1 = Layer1SignatureDetector()
        self.layer2 = Layer2MLClassifier()
        self.layer3 = Layer3TransformerAnalyzer()
    
    def layer1_signature(self, packet) -> Dict:
        return self.layer1.detect(packet)
    
    def layer2_ml(self, features: np.ndarray) -> Dict:
        return self.layer2.classify(features)
    
    def layer3_transformer(self, features: np.ndarray) -> Dict:
        return self.layer3.analyze(features)
    
    def full_pipeline(self, packet, features: np.ndarray):
        l1 = self.layer1_signature(packet)
        l2 = self.layer2_ml(features)
        l3 = self.layer3_transformer(features)
        return l1, l2, l3
