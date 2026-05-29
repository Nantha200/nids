const mongoose = require('mongoose');

// ============ PACKET LOG SCHEMA ============
const PacketLogSchema = new mongoose.Schema({
  timestamp: { type: Date, default: Date.now, index: true },
  src_ip: { type: String, required: true, index: true },
  dst_ip: { type: String, required: true },
  src_port: { type: Number },
  dst_port: { type: Number },
  protocol: { type: String, enum: ['TCP', 'UDP', 'ICMP', 'OTHER'], default: 'OTHER' },
  packet_size: { type: Number, default: 0 },
  flags: { type: String },
  ttl: { type: Number },
  
  // Detection results
  label: { type: String, enum: ['NORMAL', 'ATTACK', 'SUSPICIOUS'], default: 'NORMAL' },
  attack_type: { type: String, default: 'None' },
  threat_score: { type: Number, min: 0, max: 100, default: 0 },
  threat_level: { type: String, enum: ['safe', 'suspicious', 'malicious'], default: 'safe' },
  
  // Multi-layer detection
  layer1_result: { // Signature-based
    matched: { type: Boolean, default: false },
    rule: { type: String, default: 'none' }
  },
  layer2_result: { // ML Classification
    model: { type: String },
    confidence: { type: Number },
    prediction: { type: String }
  },
  layer3_result: { // Deep Learning
    anomaly_score: { type: Number },
    reconstruction_error: { type: Number },
    is_anomaly: { type: Boolean }
  },
  
  // SHAP explanation
  shap_values: { type: Map, of: Number },
  explanation: { type: String },
  
  // Features
  features: {
    duration: Number,
    byte_rate: Number,
    packet_rate: Number,
    inter_arrival_time: Number,
    payload_entropy: Number,
    tcp_flags_count: Number,
    unique_ports: Number
  },
  
  // Blockchain
  blockchain_hash: { type: String },
  blockchain_tx: { type: String },
  on_chain: { type: Boolean, default: false },
  
  // Response
  action_taken: { type: String, default: 'none' },
  ip_blocked: { type: Boolean, default: false }
}, {
  timestamps: true,
  collection: 'packet_logs'
});

PacketLogSchema.index({ timestamp: -1 });
PacketLogSchema.index({ src_ip: 1, timestamp: -1 });
PacketLogSchema.index({ threat_level: 1 });

// ============ ALERT SCHEMA ============
const AlertSchema = new mongoose.Schema({
  timestamp: { type: Date, default: Date.now },
  alert_id: { type: String, required: true, unique: true },
  severity: { type: String, enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'], default: 'LOW' },
  title: { type: String, required: true },
  description: { type: String },
  src_ip: { type: String },
  dst_ip: { type: String },
  attack_type: { type: String },
  threat_score: { type: Number },
  packet_id: { type: mongoose.Schema.Types.ObjectId, ref: 'PacketLog' },
  resolved: { type: Boolean, default: false },
  resolved_at: { type: Date },
  auto_blocked: { type: Boolean, default: false }
}, {
  timestamps: true,
  collection: 'alerts'
});

// ============ BLACKLIST SCHEMA ============
const BlacklistSchema = new mongoose.Schema({
  ip_address: { type: String, required: true, unique: true },
  reason: { type: String },
  threat_score: { type: Number },
  blocked_at: { type: Date, default: Date.now },
  attack_count: { type: Number, default: 1 },
  last_seen: { type: Date, default: Date.now },
  active: { type: Boolean, default: true }
}, {
  timestamps: true,
  collection: 'blacklist'
});

// ============ SYSTEM STATS SCHEMA ============
const SystemStatsSchema = new mongoose.Schema({
  timestamp: { type: Date, default: Date.now },
  total_packets: { type: Number, default: 0 },
  attack_packets: { type: Number, default: 0 },
  normal_packets: { type: Number, default: 0 },
  suspicious_packets: { type: Number, default: 0 },
  avg_threat_score: { type: Number, default: 0 },
  active_threats: { type: Number, default: 0 },
  blocked_ips: { type: Number, default: 0 },
  protocols: {
    tcp: { type: Number, default: 0 },
    udp: { type: Number, default: 0 },
    icmp: { type: Number, default: 0 },
    other: { type: Number, default: 0 }
  }
}, { collection: 'system_stats' });

// ============ FEDERATED MODEL SCHEMA ============
const FederatedModelSchema = new mongoose.Schema({
  round: { type: Number, required: true },
  node_id: { type: String, required: true },
  model_type: { type: String },
  accuracy: { type: Number },
  loss: { type: Number },
  num_samples: { type: Number },
  weights_hash: { type: String },
  timestamp: { type: Date, default: Date.now },
  aggregated: { type: Boolean, default: false }
}, { collection: 'federated_models' });

// ============ BLOCKCHAIN LOG SCHEMA ============
const BlockchainLogSchema = new mongoose.Schema({
  log_hash: { type: String, required: true, unique: true },
  tx_hash: { type: String },
  block_number: { type: Number },
  packet_ids: [{ type: mongoose.Schema.Types.ObjectId }],
  attack_count: { type: Number },
  timestamp: { type: Date, default: Date.now },
  verified: { type: Boolean, default: false },
  gas_used: { type: Number }
}, { collection: 'blockchain_logs' });

const PacketLog = mongoose.model('PacketLog', PacketLogSchema);
const Alert = mongoose.model('Alert', AlertSchema);
const Blacklist = mongoose.model('Blacklist', BlacklistSchema);
const SystemStats = mongoose.model('SystemStats', SystemStatsSchema);
const FederatedModel = mongoose.model('FederatedModel', FederatedModelSchema);
const BlockchainLog = mongoose.model('BlockchainLog', BlockchainLogSchema);

module.exports = { PacketLog, Alert, Blacklist, SystemStats, FederatedModel, BlockchainLog };
