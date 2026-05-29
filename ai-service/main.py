"""
NIDS AI Service - Multi-Model Detection Engine
PhD-Level Network Intrusion Detection System
"""

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Optional, Dict, List, Any
import asyncio
import json
import logging
import numpy as np
from datetime import datetime

# Import detection modules
from detection.multi_layer_pipeline import MultiLayerDetectionPipeline
from detection.anomaly_detector import AnomalyDetector
from detection.threat_scorer import ThreatScorer
from detection.protocol_analyzer import ProtocolAnalyzer
from models.model_manager import ModelManager
from federated.fl_simulation import FederatedLearningSimulation

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

app = FastAPI(
    title="NIDS AI Service",
    description="PhD-Level Multi-Model Network Intrusion Detection System",
    version="3.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"]
)

# Initialize components
pipeline = MultiLayerDetectionPipeline()
anomaly_detector = AnomalyDetector()
threat_scorer = ThreatScorer()
protocol_analyzer = ProtocolAnalyzer()
model_manager = ModelManager()
fl_sim = FederatedLearningSimulation()

capture_active = False

# ============ SCHEMAS ============
class PacketData(BaseModel):
    id: Optional[str] = None
    src_ip: str = "0.0.0.0"
    dst_ip: str = "0.0.0.0"
    src_port: int = 0
    dst_port: int = 0
    protocol: str = "TCP"
    packet_size: int = 0
    ttl: Optional[int] = 64
    flags: Optional[str] = ""
    timestamp: Optional[str] = None
    features: Optional[Dict[str, float]] = {}
    is_attack: Optional[bool] = False
    attack_type: Optional[str] = "None"

class FederatedTrainRequest(BaseModel):
    num_nodes: int = 3
    rounds: int = 5
    dataset_size: int = 1000

class AnalysisResponse(BaseModel):
    threat_score: float
    threat_level: str
    label: str
    attack_type: str
    confidence: float
    layer1_result: Dict
    layer2_result: Dict
    layer3_result: Dict
    anomaly_result: Dict
    shap_values: Dict
    explanation: str
    protocol_analysis: Dict
    models: Dict


# ============ ENDPOINTS ============

@app.get("/health")
async def health():
    return {
        "status": "operational",
        "models": model_manager.get_status(),
        "capture": capture_active,
        "timestamp": datetime.now().isoformat()
    }


@app.post("/analyze", response_model=AnalysisResponse)
async def analyze_packet(packet: PacketData):
    """Full multi-layer analysis pipeline"""
    try:
        features = extract_features(packet)
        
        # Layer 1: Signature-based
        layer1 = pipeline.layer1_signature(packet)
        
        # Layer 2: ML Classification (RF + LSTM)
        layer2 = pipeline.layer2_ml(features)
        
        # Layer 3: Transformer deep analysis
        layer3 = pipeline.layer3_transformer(features)
        
        # Anomaly Detection (Autoencoder + Statistical)
        anomaly = anomaly_detector.detect(features)
        
        # Protocol analysis
        proto_analysis = protocol_analyzer.analyze(packet)
        
        # Compute threat score
        score = threat_scorer.compute(layer1, layer2, layer3, anomaly)
        
        # SHAP explanation
        shap_vals = model_manager.explain(features)
        explanation = generate_explanation(score, layer1, layer2, anomaly, packet)
        
        # Determine label
        threat_level = "malicious" if score >= 70 else "suspicious" if score >= 40 else "safe"
        label = "ATTACK" if score >= 70 else "SUSPICIOUS" if score >= 40 else "NORMAL"
        attack_type = determine_attack_type(layer1, layer2, anomaly, packet)
        
        return AnalysisResponse(
            threat_score=round(score, 2),
            threat_level=threat_level,
            label=label,
            attack_type=attack_type,
            confidence=float(np.mean([layer2['confidence'], layer3['confidence']])),
            layer1_result=layer1,
            layer2_result=layer2,
            layer3_result=layer3,
            anomaly_result=anomaly,
            shap_values=shap_vals,
            explanation=explanation,
            protocol_analysis=proto_analysis,
            models={
                "random_forest": layer2.get("rf_result", {}),
                "lstm": layer2.get("lstm_result", {}),
                "transformer": layer3,
                "autoencoder": anomaly
            }
        )
    except Exception as e:
        logger.error(f"Analysis error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/predict")
async def predict(packet: PacketData):
    """Quick prediction endpoint"""
    return await analyze_packet(packet)


@app.post("/capture/start")
async def start_capture(background_tasks: BackgroundTasks, rate: int = 2):
    global capture_active
    capture_active = True
    background_tasks.add_task(scapy_capture_simulation, rate)
    return {"status": "started", "rate": rate}


@app.post("/capture/stop")
async def stop_capture():
    global capture_active
    capture_active = False
    return {"status": "stopped"}


@app.post("/federated/train")
async def federated_train(req: FederatedTrainRequest):
    """Simulate Flower federated learning"""
    results = await fl_sim.run_simulation(req.num_nodes, req.rounds, req.dataset_size)
    return results


@app.get("/models/status")
async def model_status():
    return model_manager.get_detailed_status()


@app.post("/models/retrain")
async def retrain_models(background_tasks: BackgroundTasks):
    background_tasks.add_task(model_manager.retrain)
    return {"message": "Model retraining started in background"}


# ============ HELPER FUNCTIONS ============

def extract_features(packet: PacketData) -> np.ndarray:
    """Extract numerical feature vector from packet"""
    features = packet.features or {}
    return np.array([
        packet.src_port / 65535.0,
        packet.dst_port / 65535.0,
        packet.packet_size / 1500.0,
        (packet.ttl or 64) / 255.0,
        1.0 if packet.protocol == 'TCP' else 0.0,
        1.0 if packet.protocol == 'UDP' else 0.0,
        1.0 if packet.protocol == 'ICMP' else 0.0,
        features.get('duration', 0) / 100.0,
        features.get('byte_rate', 0) / 10000.0,
        features.get('packet_rate', 0) / 1000.0,
        features.get('inter_arrival_time', 0) / 500.0,
        features.get('payload_entropy', 0) / 8.0,
        features.get('tcp_flags_count', 0) / 10.0,
        features.get('unique_ports', 0) / 100.0,
        # IP-based heuristic
        float(sum(int(x) for x in packet.src_ip.split('.') if x.isdigit())) / 1020.0
    ], dtype=np.float32)


def determine_attack_type(layer1, layer2, anomaly, packet):
    if layer1.get('matched') and layer1.get('rule'):
        rule = layer1['rule']
        if 'port_scan' in rule: return 'Port Scan'
        if 'ddos' in rule or 'dos' in rule.lower(): return 'DDoS'
        if 'brute' in rule: return 'Brute Force'
        if 'sqli' in rule: return 'SQL Injection'
        return 'Signature Match'
    if anomaly.get('is_zero_day'): return 'Zero-Day Anomaly'
    if layer2.get('prediction') == 'ATTACK':
        return layer2.get('attack_type', packet.attack_type or 'Unknown')
    return packet.attack_type or 'None'


def generate_explanation(score, layer1, layer2, anomaly, packet):
    parts = []
    if layer1.get('matched'):
        parts.append(f"Matched signature rule: {layer1.get('rule', 'unknown')}")
    if layer2.get('confidence', 0) > 0.75:
        parts.append(f"ML model confidence: {layer2['confidence']:.1%}")
    if anomaly.get('reconstruction_error', 0) > 0.3:
        parts.append(f"High autoencoder reconstruction error: {anomaly['reconstruction_error']:.3f}")
    if anomaly.get('statistical_zscore', 0) > 2.5:
        parts.append(f"Statistical anomaly (z-score={anomaly['statistical_zscore']:.2f})")
    if packet.features and packet.features.get('payload_entropy', 0) > 7:
        parts.append("Abnormally high payload entropy (possible encryption/obfuscation)")
    if not parts:
        parts.append("Normal traffic patterns within expected bounds")
    return " | ".join(parts)


async def scapy_capture_simulation(rate: int):
    """Simulated packet capture (real Scapy requires root)"""
    try:
        from scapy.all import sniff, IP, TCP, UDP, ICMP
        # Real Scapy capture (requires root/admin)
        def process_packet(pkt):
            if not capture_active:
                return
            # process actual packet
            pass
        sniff(prn=process_packet, store=0, timeout=0)
    except Exception:
        logger.info("Scapy not available in this environment - using simulation")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=True)
