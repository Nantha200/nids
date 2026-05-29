const logger = require('./logger');

function initSocketHandlers(io) {
  io.on('connection', (socket) => {
    logger.info(`🔌 Client connected: ${socket.id}`);

    // Send current stats on connect
    socket.emit('stats_update', {
      total_packets: global.packetCount || 0,
      attack_packets: global.attackCount || 0,
      normal_packets: (global.packetCount || 0) - (global.attackCount || 0),
      threat_stats: global.threatStats || { safe: 0, suspicious: 0, malicious: 0 },
      blacklisted_count: global.blacklistedIPs ? global.blacklistedIPs.size : 0
    });

    socket.emit('capture_status', { active: global.captureActive || false });

    // Handle client requests
    socket.on('request_stats', () => {
      socket.emit('stats_update', {
        total_packets: global.packetCount || 0,
        attack_packets: global.attackCount || 0,
        normal_packets: (global.packetCount || 0) - (global.attackCount || 0),
        threat_stats: global.threatStats || { safe: 0, suspicious: 0, malicious: 0 },
        blacklisted_count: global.blacklistedIPs ? global.blacklistedIPs.size : 0
      });
    });

    socket.on('subscribe_threat_level', (level) => {
      socket.join(`threat_${level}`);
    });

    socket.on('disconnect', () => {
      logger.info(`🔌 Client disconnected: ${socket.id}`);
    });

    socket.on('error', (err) => {
      logger.error('Socket error:', err.message);
    });
  });
}

module.exports = { initSocketHandlers };
