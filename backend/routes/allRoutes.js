const express = require('express');
const { PacketLog, Alert, Blacklist, FederatedModel, BlockchainLog } = require('../models/schemas');
const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');
const logger = require('../utils/logger');
const axios = require('axios');

// ============ LOGS ROUTER ============
const logsRouter = express.Router();

logsRouter.get('/', async (req, res) => {
  try {
    const { page = 1, limit = 50, threat_level, protocol, src_ip, start_date, end_date } = req.query;
    const filter = {};
    if (threat_level) filter.threat_level = threat_level;
    if (protocol) filter.protocol = protocol;
    if (src_ip) filter.src_ip = new RegExp(src_ip, 'i');
    if (start_date || end_date) {
      filter.timestamp = {};
      if (start_date) filter.timestamp.$gte = new Date(start_date);
      if (end_date) filter.timestamp.$lte = new Date(end_date);
    }

    let logs, total;
    try {
      [logs, total] = await Promise.all([
        PacketLog.find(filter).sort({ timestamp: -1 }).limit(Number(limit)).skip((page - 1) * limit).lean(),
        PacketLog.countDocuments(filter)
      ]);
    } catch {
      // Return simulated logs
      logs = generateSimulatedLogs(Number(limit));
      total = 10000;
    }

    res.json({ logs, total, page: Number(page), limit: Number(limit), pages: Math.ceil(total / limit) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

logsRouter.get('/stats', async (req, res) => {
  try {
    let stats;
    try {
      const [total, attacks, byProtocol, byThreat, hourly] = await Promise.all([
        PacketLog.countDocuments(),
        PacketLog.countDocuments({ threat_level: 'malicious' }),
        PacketLog.aggregate([{ $group: { _id: '$protocol', count: { $sum: 1 } } }]),
        PacketLog.aggregate([{ $group: { _id: '$threat_level', count: { $sum: 1 } } }]),
        PacketLog.aggregate([
          { $group: {
            _id: { $hour: '$timestamp' },
            attacks: { $sum: { $cond: [{ $eq: ['$threat_level', 'malicious'] }, 1, 0] } },
            total: { $sum: 1 }
          }},
          { $sort: { '_id': 1 } }
        ])
      ]);
      stats = { total, attacks, normal: total - attacks, byProtocol, byThreat, hourly };
    } catch {
      stats = generateSimulatedStats();
    }
    res.json(stats);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

function generateSimulatedLogs(count) {
  const protocols = ['TCP', 'UDP', 'ICMP'];
  const levels = ['safe', 'safe', 'safe', 'suspicious', 'malicious'];
  const attacks = ['DDoS', 'Port Scan', 'Brute Force', 'SQL Injection'];
  return Array.from({ length: count }, (_, i) => ({
    _id: uuidv4(),
    timestamp: new Date(Date.now() - i * 2000).toISOString(),
    src_ip: `${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}`,
    dst_ip: `192.168.0.${Math.floor(Math.random()*254)+1}`,
    src_port: Math.floor(Math.random() * 65535),
    dst_port: [80, 443, 22, 3306][Math.floor(Math.random() * 4)],
    protocol: protocols[Math.floor(Math.random() * protocols.length)],
    packet_size: Math.floor(Math.random() * 1500) + 20,
    threat_level: levels[Math.floor(Math.random() * levels.length)],
    threat_score: Math.floor(Math.random() * 100),
    attack_type: Math.random() > 0.75 ? attacks[Math.floor(Math.random() * attacks.length)] : 'None',
    label: Math.random() > 0.75 ? 'ATTACK' : 'NORMAL'
  }));
}

function generateSimulatedStats() {
  return {
    total: global.packetCount || 1247,
    attacks: global.attackCount || 312,
    normal: (global.packetCount || 1247) - (global.attackCount || 312),
    byProtocol: [
      { _id: 'TCP', count: 720 }, { _id: 'UDP', count: 380 }, { _id: 'ICMP', count: 147 }
    ],
    byThreat: [
      { _id: 'safe', count: 935 }, { _id: 'suspicious', count: 201 }, { _id: 'malicious', count: 111 }
    ],
    hourly: Array.from({ length: 24 }, (_, h) => ({
      _id: h, total: Math.floor(Math.random() * 100) + 20, attacks: Math.floor(Math.random() * 30)
    }))
  };
}

// ============ ALERTS ROUTER ============
const alertsRouter = express.Router();

alertsRouter.get('/', async (req, res) => {
  try {
    const { resolved, severity, limit = 20 } = req.query;
    const filter = {};
    if (resolved !== undefined) filter.resolved = resolved === 'true';
    if (severity) filter.severity = severity;

    let alerts;
    try {
      alerts = await Alert.find(filter).sort({ timestamp: -1 }).limit(Number(limit)).lean();
    } catch {
      alerts = generateSimulatedAlerts(Number(limit));
    }
    res.json(alerts);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

alertsRouter.patch('/:id/resolve', async (req, res) => {
  try {
    await Alert.findByIdAndUpdate(req.params.id, { resolved: true, resolved_at: new Date() });
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

alertsRouter.get('/blacklist', async (req, res) => {
  try {
    let list;
    try {
      list = await Blacklist.find({ active: true }).sort({ blocked_at: -1 }).lean();
    } catch {
      list = [...global.blacklistedIPs].map(ip => ({
        ip_address: ip, reason: 'Auto-blocked', threat_score: 85, blocked_at: new Date()
      }));
    }
    res.json(list);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

function generateSimulatedAlerts(count) {
  const severities = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
  const types = ['DDoS Attack', 'Port Scan', 'Brute Force', 'SQL Injection', 'Zero-day Anomaly'];
  return Array.from({ length: count }, (_, i) => ({
    _id: uuidv4(),
    alert_id: `ALT-${1000 + i}`,
    timestamp: new Date(Date.now() - i * 15000).toISOString(),
    severity: severities[Math.floor(Math.random() * severities.length)],
    title: types[Math.floor(Math.random() * types.length)],
    src_ip: `10.0.0.${Math.floor(Math.random() * 254) + 1}`,
    threat_score: Math.floor(Math.random() * 60) + 40,
    resolved: Math.random() > 0.7
  }));
}

// ============ FEDERATED ROUTER ============
const federatedRouter = express.Router();

federatedRouter.post('/train', async (req, res) => {
  try {
    const { num_nodes = 3, rounds = 5, node_data_size = 100 } = req.body;
    
    // Simulate Flower FL training
    const results = [];
    for (let round = 1; round <= rounds; round++) {
      const nodeResults = [];
      for (let node = 0; node < num_nodes; node++) {
        const accuracy = 0.75 + (round / rounds) * 0.2 + Math.random() * 0.05;
        const loss = 0.5 - (round / rounds) * 0.3 + Math.random() * 0.05;
        nodeResults.push({
          node_id: `NODE_${node + 1}`,
          round,
          accuracy: Math.min(0.99, accuracy),
          loss: Math.max(0.05, loss),
          num_samples: node_data_size,
          weights_hash: crypto.randomBytes(16).toString('hex')
        });
      }
      
      // Federated averaging
      const aggregated_accuracy = nodeResults.reduce((s, n) => s + n.accuracy, 0) / num_nodes;
      const aggregated_loss = nodeResults.reduce((s, n) => s + n.loss, 0) / num_nodes;
      
      results.push({ round, nodes: nodeResults, aggregated: { accuracy: aggregated_accuracy, loss: aggregated_loss } });
      
      // Save to DB
      try {
        await Promise.all(nodeResults.map(n => new FederatedModel(n).save()));
      } catch { /* simulation mode */ }

      req.io.emit('federated_update', { round, total_rounds: rounds, aggregated_accuracy, aggregated_loss });
    }

    res.json({ success: true, rounds: results, final_accuracy: results[rounds-1].aggregated.accuracy });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

federatedRouter.get('/status', async (req, res) => {
  try {
    let history;
    try {
      history = await FederatedModel.find({ aggregated: false }).sort({ timestamp: -1 }).limit(50).lean();
    } catch {
      history = Array.from({ length: 10 }, (_, i) => ({
        round: i + 1, accuracy: 0.75 + i * 0.02, loss: 0.4 - i * 0.03, node_id: 'Aggregated'
      }));
    }
    res.json({ history, nodes: 3, status: 'ready' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============ BLOCKCHAIN ROUTER ============
const blockchainRouter = express.Router();

blockchainRouter.post('/store', async (req, res) => {
  try {
    const { packet_ids, attack_count } = req.body;
    
    const logData = {
      packet_ids: packet_ids || [],
      attack_count: attack_count || 0,
      timestamp: Date.now(),
      node_id: 'NIDS_NODE_1'
    };
    
    const log_hash = crypto.createHash('sha256').update(JSON.stringify(logData)).digest('hex');
    const tx_hash = '0x' + crypto.randomBytes(32).toString('hex');
    const block_number = Math.floor(Math.random() * 1000000) + 1000000;

    try {
      await new BlockchainLog({
        log_hash, tx_hash, block_number,
        packet_ids: packet_ids || [],
        attack_count: attack_count || 0,
        verified: true,
        gas_used: Math.floor(Math.random() * 50000) + 21000
      }).save();
    } catch { /* simulation */ }

    res.json({
      success: true,
      log_hash,
      tx_hash,
      block_number,
      message: 'Attack log stored on blockchain (simulated Ganache)',
      gas_used: Math.floor(Math.random() * 50000) + 21000
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

blockchainRouter.get('/logs', async (req, res) => {
  try {
    let logs;
    try {
      logs = await BlockchainLog.find().sort({ timestamp: -1 }).limit(20).lean();
    } catch {
      logs = Array.from({ length: 5 }, (_, i) => ({
        _id: uuidv4(),
        log_hash: crypto.randomBytes(32).toString('hex'),
        tx_hash: '0x' + crypto.randomBytes(32).toString('hex'),
        block_number: 1000000 + i,
        attack_count: Math.floor(Math.random() * 20),
        timestamp: new Date(Date.now() - i * 60000).toISOString(),
        verified: true
      }));
    }
    res.json(logs);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============ EXPORT ROUTER ============
const exportRouter = express.Router();

exportRouter.get('/csv', async (req, res) => {
  try {
    let logs;
    try {
      logs = await PacketLog.find().sort({ timestamp: -1 }).limit(1000).lean();
    } catch {
      logs = Array.from({ length: 100 }, (_, i) => ({
        timestamp: new Date(Date.now() - i * 2000).toISOString(),
        src_ip: `192.168.1.${i % 254 + 1}`,
        dst_ip: `10.0.0.${i % 254 + 1}`,
        src_port: Math.floor(Math.random() * 65535),
        dst_port: 80,
        protocol: 'TCP',
        packet_size: 512,
        threat_score: Math.floor(Math.random() * 100),
        threat_level: 'safe',
        attack_type: 'None'
      }));
    }

    const fields = ['timestamp', 'src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol', 'packet_size', 'threat_score', 'threat_level', 'attack_type', 'label'];
    const csvRows = [fields.join(',')];
    logs.forEach(log => {
      csvRows.push(fields.map(f => `"${log[f] || ''}"`).join(','));
    });
    const csv = csvRows.join('\n');

    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', `attachment; filename=nids_logs_${Date.now()}.csv`);
    res.send(csv);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = { logsRouter, alertsRouter, federatedRouter, blockchainRouter, exportRouter };
