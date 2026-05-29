const { Alert } = require('../models/schemas');
const { v4: uuidv4 } = require('uuid');
const logger = require('./logger');

const SEVERITY_MAP = {
  malicious: (score) => score >= 90 ? 'CRITICAL' : 'HIGH',
  suspicious: (score) => score >= 55 ? 'MEDIUM' : 'LOW'
};

const ATTACK_TITLES = {
  'DDoS': '🔴 Distributed Denial of Service Attack Detected',
  'Port Scan': '🟠 Port Scanning Activity Detected',
  'Brute Force': '🔴 Brute Force Attack Detected',
  'SQL Injection': '🔴 SQL Injection Attempt Detected',
  'XSS': '🟠 Cross-Site Scripting Attempt Detected',
  'MITM': '🔴 Man-in-the-Middle Attack Detected',
  'DoS': '🔴 Denial of Service Attack Detected',
  'Zero-day': '⚫ Zero-Day Anomaly Detected',
  'Unknown': '🟡 Unknown Threat Pattern Detected',
  'None': '🟡 Suspicious Activity Detected'
};

async function generateThreatAlert(packet, io) {
  try {
    if (packet.threat_level === 'safe') return null;

    const severity = SEVERITY_MAP[packet.threat_level]
      ? SEVERITY_MAP[packet.threat_level](packet.threat_score)
      : 'LOW';

    const alertData = {
      alert_id: `ALT-${Date.now()}-${uuidv4().slice(0, 8)}`,
      severity,
      title: ATTACK_TITLES[packet.attack_type] || ATTACK_TITLES['Unknown'],
      description: `${packet.attack_type} detected from ${packet.src_ip}. Threat score: ${packet.threat_score}/100. ${packet.explanation || ''}`,
      src_ip: packet.src_ip,
      dst_ip: packet.dst_ip,
      attack_type: packet.attack_type,
      threat_score: packet.threat_score,
      auto_blocked: packet.ip_blocked || false
    };

    try {
      const alert = new Alert(alertData);
      await alert.save();
      return alert;
    } catch {
      return alertData;
    }
  } catch (err) {
    logger.error('Alert generation error:', err.message);
    return null;
  }
}

module.exports = { generateThreatAlert };
