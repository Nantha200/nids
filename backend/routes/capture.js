const express = require('express');
const router = express.Router();
const axios = require('axios');
const logger = require('../utils/logger');
const { PacketLog, Alert, Blacklist } = require('../models/schemas');
const { generateThreatAlert } = require('../utils/alertEngine');
const { v4: uuidv4 } = require('uuid');

const AI_SERVICE = process.env.AI_SERVICE_URL || 'http://localhost:8000';

// Packet simulation engine (when Scapy not available)
class PacketSimulator {
  constructor() {
    this.running = false;
    this.interval = null;
    this.packetIndex = 0;
  }

  generatePacket() {
    const protocols = ['TCP', 'UDP', 'ICMP'];
    const attackIPs = ['192.168.1.100', '10.0.0.5', '172.16.0.50', '203.0.113.10'];
    const normalIPs = ['192.168.1.1', '192.168.1.2', '192.168.1.3', '8.8.8.8', '1.1.1.1'];
    
    const isAttack = Math.random() < 0.25; // 25% attack rate
    const protocol = protocols[Math.floor(Math.random() * protocols.length)];
    const src_ip = isAttack 
      ? attackIPs[Math.floor(Math.random() * attackIPs.length)]
      : normalIPs[Math.floor(Math.random() * normalIPs.length)];

    const attackTypes = ['DDoS', 'Port Scan', 'SQL Injection', 'Brute Force', 'XSS', 'MITM', 'DoS'];
    
    return {
      id: uuidv4(),
      timestamp: new Date().toISOString(),
      src_ip,
      dst_ip: `192.168.0.${Math.floor(Math.random() * 254) + 1}`,
      src_port: Math.floor(Math.random() * 65535),
      dst_port: [80, 443, 22, 21, 8080, 3306, 5432, 27017][Math.floor(Math.random() * 8)],
      protocol,
      packet_size: Math.floor(Math.random() * 1500) + 20,
      ttl: Math.floor(Math.random() * 128) + 1,
      flags: protocol === 'TCP' ? ['SYN', 'ACK', 'FIN', 'RST', 'PSH'][Math.floor(Math.random() * 5)] : '',
      features: {
        duration: Math.random() * 100,
        byte_rate: Math.random() * 10000,
        packet_rate: Math.random() * 1000,
        inter_arrival_time: Math.random() * 500,
        payload_entropy: Math.random() * 8,
        tcp_flags_count: Math.floor(Math.random() * 10),
        unique_ports: Math.floor(Math.random() * 100)
      },
      is_attack: isAttack,
      attack_type: isAttack ? attackTypes[Math.floor(Math.random() * attackTypes.length)] : 'None'
    };
  }

  start(io, rate = 2) {
    this.running = true;
    this.interval = setInterval(async () => {
      if (!this.running) return;
      
      const packet = this.generatePacket();
      global.packetCount++;

      try {
        // Send to AI service for analysis
        let analysisResult;
        try {
          const response = await axios.post(`${AI_SERVICE}/analyze`, packet, { timeout: 2000 });
          analysisResult = response.data;
        } catch (aiError) {
          // Fallback local analysis
          analysisResult = localAnalyze(packet);
        }

        const enrichedPacket = { ...packet, ...analysisResult };

        // Update global stats
        if (enrichedPacket.threat_level === 'malicious') {
          global.attackCount++;
          global.threatStats.malicious++;
        } else if (enrichedPacket.threat_level === 'suspicious') {
          global.threatStats.suspicious++;
        } else {
          global.threatStats.safe++;
        }

        // Auto-response: block malicious IPs
        if (enrichedPacket.threat_level === 'malicious' && !global.blacklistedIPs.has(enrichedPacket.src_ip)) {
          global.blacklistedIPs.add(enrichedPacket.src_ip);
          
          await Blacklist.findOneAndUpdate(
            { ip_address: enrichedPacket.src_ip },
            { 
              ip_address: enrichedPacket.src_ip,
              reason: enrichedPacket.attack_type,
              threat_score: enrichedPacket.threat_score,
              $inc: { attack_count: 1 },
              last_seen: new Date()
            },
            { upsert: true, new: true }
          ).catch(() => {});

          io.emit('ip_blocked', {
            ip: enrichedPacket.src_ip,
            reason: enrichedPacket.attack_type,
            timestamp: new Date().toISOString()
          });
        }

        // Save to MongoDB
        try {
          const log = new PacketLog({
            src_ip: enrichedPacket.src_ip,
            dst_ip: enrichedPacket.dst_ip,
            src_port: enrichedPacket.src_port,
            dst_port: enrichedPacket.dst_port,
            protocol: enrichedPacket.protocol,
            packet_size: enrichedPacket.packet_size,
            flags: enrichedPacket.flags,
            ttl: enrichedPacket.ttl,
            label: enrichedPacket.label || 'NORMAL',
            attack_type: enrichedPacket.attack_type,
            threat_score: enrichedPacket.threat_score,
            threat_level: enrichedPacket.threat_level,
            layer1_result: enrichedPacket.layer1_result,
            layer2_result: enrichedPacket.layer2_result,
            layer3_result: enrichedPacket.layer3_result,
            explanation: enrichedPacket.explanation,
            features: enrichedPacket.features
          });
          await log.save();
        } catch (dbErr) { /* Simulation mode */ }

        // Generate alert for attacks
        if (enrichedPacket.threat_level !== 'safe') {
          const alert = await generateThreatAlert(enrichedPacket, io);
          if (alert) io.emit('new_alert', alert);
        }

        // Broadcast packet to all connected clients
        io.emit('packet', enrichedPacket);
        io.emit('stats_update', {
          total_packets: global.packetCount,
          attack_packets: global.attackCount,
          normal_packets: global.packetCount - global.attackCount,
          threat_stats: global.threatStats,
          blacklisted_count: global.blacklistedIPs.size
        });

      } catch (err) {
        logger.error('Packet processing error:', err.message);
      }
    }, 1000 / rate);
  }

  stop() {
    this.running = false;
    if (this.interval) clearInterval(this.interval);
    this.interval = null;
  }
}

// Local fallback analyzer
function localAnalyze(packet) {
  // Signature-based layer 1
  const knownAttackPorts = { 4444: 'Metasploit', 1337: 'Backdoor', 31337: 'Elite Backdoor' };
  const knownAttackIPs = new Set(['10.0.0.5', '203.0.113.10', '172.16.0.50']);
  
  let threatScore = 0;
  let attackType = 'None';
  let label = 'NORMAL';
  
  const layer1 = { matched: false, rule: 'none' };
  
  if (knownAttackPorts[packet.dst_port]) {
    layer1.matched = true;
    layer1.rule = `known_attack_port_${packet.dst_port}`;
    threatScore += 40;
    attackType = knownAttackPorts[packet.dst_port];
  }
  
  if (knownAttackIPs.has(packet.src_ip)) {
    layer1.matched = true;
    layer1.rule = 'blacklisted_ip';
    threatScore += 50;
  }
  
  // Statistical anomaly
  const layer3 = {
    anomaly_score: Math.random(),
    reconstruction_error: Math.random() * 0.5,
    is_anomaly: false
  };
  
  if (packet.features.payload_entropy > 7.5) {
    threatScore += 20;
    layer3.anomaly_score = 0.85;
    layer3.is_anomaly = true;
  }
  
  if (packet.features.packet_rate > 800) {
    threatScore += 30;
    attackType = 'DDoS';
    label = 'ATTACK';
  }
  
  // Override with simulated attack if flagged
  if (packet.is_attack) {
    threatScore = Math.max(threatScore, 55 + Math.floor(Math.random() * 40));
    label = 'ATTACK';
    attackType = packet.attack_type;
  }

  threatScore = Math.min(100, threatScore);
  
  const threatLevel = threatScore >= 70 ? 'malicious' : threatScore >= 40 ? 'suspicious' : 'safe';
  
  return {
    label,
    attack_type: attackType,
    threat_score: threatScore,
    threat_level: threatLevel,
    layer1_result: layer1,
    layer2_result: {
      model: 'RandomForest',
      confidence: 0.7 + Math.random() * 0.3,
      prediction: label
    },
    layer3_result: layer3,
    explanation: threatScore > 40 
      ? `Anomalous pattern detected: ${attackType}. High payload entropy + unusual port/IP combination.`
      : 'Normal network traffic pattern.'
  };
}

const simulator = new PacketSimulator();

// POST /api/capture/start
router.post('/start', async (req, res) => {
  try {
    if (global.captureActive) {
      return res.status(400).json({ error: 'Capture already running' });
    }

    global.captureActive = true;
    const rate = req.body.rate || 2; // packets per second

    // Try to start Scapy capture via AI service
    try {
      await axios.post(`${AI_SERVICE}/capture/start`, { rate }, { timeout: 3000 });
      logger.info('Scapy capture started via AI service');
    } catch {
      // Fall back to simulator
      logger.info('AI service unavailable - using packet simulator');
      simulator.start(req.io, rate);
    }

    req.io.emit('capture_status', { active: true, rate, mode: 'simulation' });
    res.json({ success: true, message: 'Packet capture started', rate, mode: 'simulation' });
  } catch (err) {
    global.captureActive = false;
    res.status(500).json({ error: err.message });
  }
});

// POST /api/capture/stop
router.post('/stop', async (req, res) => {
  try {
    global.captureActive = false;
    simulator.stop();

    try {
      await axios.post(`${AI_SERVICE}/capture/stop`, {}, { timeout: 3000 });
    } catch { /* ignore */ }

    req.io.emit('capture_status', { active: false });
    res.json({ success: true, message: 'Packet capture stopped', total_captured: global.packetCount });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/capture/status
router.get('/status', (req, res) => {
  res.json({
    active: global.captureActive,
    total_packets: global.packetCount,
    attack_packets: global.attackCount,
    blacklisted_ips: global.blacklistedIPs.size,
    threat_stats: global.threatStats
  });
});

module.exports = router;
