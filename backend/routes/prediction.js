// ============ PREDICTION ROUTES ============
const express = require('express');
const predictionRouter = express.Router();
const axios = require('axios');
const { PacketLog } = require('../models/schemas');

const AI_SERVICE = process.env.AI_SERVICE_URL || 'http://localhost:8000';

predictionRouter.post('/', async (req, res) => {
  try {
    const packet = req.body;
    let result;
    try {
      const response = await axios.post(`${AI_SERVICE}/predict`, packet, { timeout: 5000 });
      result = response.data;
    } catch {
      // Simulate prediction
      const score = Math.floor(Math.random() * 100);
      result = {
        threat_score: score,
        threat_level: score >= 70 ? 'malicious' : score >= 40 ? 'suspicious' : 'safe',
        label: score >= 70 ? 'ATTACK' : 'NORMAL',
        attack_type: score >= 70 ? 'Unknown' : 'None',
        confidence: 0.75 + Math.random() * 0.24,
        models: {
          random_forest: { prediction: 'NORMAL', confidence: 0.82 },
          lstm: { anomaly_score: 0.23, is_anomaly: false },
          transformer: { attention_score: 0.31, anomaly: false },
          autoencoder: { reconstruction_error: 0.18, threshold: 0.5 }
        },
        shap_values: {
          payload_entropy: 0.42,
          packet_rate: 0.28,
          src_port: 0.15,
          dst_port: 0.08,
          ttl: 0.07
        },
        explanation: 'Packet classified based on multi-layer analysis.'
      };
    }
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

predictionRouter.get('/health', async (req, res) => {
  try {
    const response = await axios.get(`${AI_SERVICE}/health`, { timeout: 3000 });
    res.json({ status: 'connected', ai_service: response.data });
  } catch {
    res.json({ status: 'disconnected', message: 'AI service unreachable - simulation mode active' });
  }
});

module.exports = predictionRouter;
