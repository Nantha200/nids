const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const mongoose = require('mongoose');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
const rateLimit = require('express-rate-limit');
require('dotenv').config();

const captureRoutes = require('./routes/capture');
const predictionRoutes = require('./routes/prediction');
const logsRoutes = require('./routes/logs');
const alertsRoutes = require('./routes/alerts');
const federatedRoutes = require('./routes/federated');
const blockchainRoutes = require('./routes/blockchain');
const exportRoutes = require('./routes/export');

const { initSocketHandlers } = require('./utils/socketHandlers');
const logger = require('./utils/logger');

const app = express();
const server = http.createServer(app);

// =============================
// Socket.io Configuration
// =============================
const io = new Server(server, {
  cors: {
    origin: ['http://localhost:3000', 'http://127.0.0.1:3000'],
    methods: ['GET', 'POST'],
    credentials: true
  },
  transports: ['websocket', 'polling']
});

// =============================
// Security Middleware
// =============================
app.use(
  helmet({
    contentSecurityPolicy: false
  })
);

app.use(
  cors({
    origin: ['http://localhost:3000', 'http://127.0.0.1:3000'],
    credentials: true
  })
);

// Logging
app.use(
  morgan('combined', {
    stream: {
      write: (msg) => logger.info(msg.trim())
    }
  })
);

// Body Parser
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

// =============================
// Rate Limiter
// =============================
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 1000,
  message: {
    error: 'Too many requests, please try again later.'
  }
});

app.use('/api/', limiter);

// =============================
// Attach Socket to Requests
// =============================
app.use((req, res, next) => {
  req.io = io;
  next();
});

// =============================
// Root Routes
// =============================
app.get('/', (req, res) => {
  res.send('🛡️ NIDS Backend Server is Running');
});

app.get('/api', (req, res) => {
  res.json({
    message: '🛡️ NIDS Backend API Running',
    version: '3.0',
    status: 'operational',
    endpoints: {
      health: '/api/health',
      capture: '/api/capture',
      predict: '/api/predict',
      logs: '/api/logs',
      alerts: '/api/alerts',
      federated: '/api/federated',
      blockchain: '/api/blockchain',
      export: '/api/export'
    }
  });
});

// =============================
// API Routes
// =============================
app.use('/api/capture', captureRoutes);
app.use('/api/predict', predictionRoutes);
app.use('/api/logs', logsRoutes);
app.use('/api/alerts', alertsRoutes);
app.use('/api/federated', federatedRoutes);
app.use('/api/blockchain', blockchainRoutes);
app.use('/api/export', exportRoutes);

// =============================
// Health Check Route
// =============================
app.get('/api/health', async (req, res) => {
  try {
    res.json({
      status: 'operational',
      timestamp: new Date().toISOString(),
      services: {
        database:
          mongoose.connection.readyState === 1
            ? 'connected'
            : 'disconnected',
        websocket: 'active',
        ai_service: 'check /api/predict/health'
      },
      stats: {
        captureActive: global.captureActive,
        totalPackets: global.packetCount,
        totalAttacks: global.attackCount,
        blacklistedIPs: global.blacklistedIPs.size
      }
    });
  } catch (error) {
    res.status(500).json({
      status: 'error',
      error: error.message
    });
  }
});

// =============================
// 404 Handler
// =============================
app.use((req, res) => {
  res.status(404).json({
    error: 'Endpoint not found',
    path: req.originalUrl
  });
});

// =============================
// MongoDB Connection
// =============================
mongoose
  .connect(process.env.MONGO_URI || 'mongodb://localhost:27017/nids', {
    useNewUrlParser: true,
    useUnifiedTopology: true
  })
  .then(() => {
    logger.info('✅ MongoDB connected successfully');
  })
  .catch((err) => {
    logger.warn(
      '⚠️ MongoDB connection failed - running in simulation mode:',
      err.message
    );
  });

// =============================
// Socket Initialization
// =============================
initSocketHandlers(io);

// =============================
// Global Variables
// =============================
global.io = io;
global.captureActive = false;
global.packetCount = 0;
global.attackCount = 0;
global.blacklistedIPs = new Set();

global.threatStats = {
  safe: 0,
  suspicious: 0,
  malicious: 0
};

// =============================
// Server Startup
// =============================
const PORT = process.env.PORT || 5000;

server.listen(PORT, () => {
  logger.info(`🚀 NIDS Backend running on port ${PORT}`);
  logger.info(`🔒 Security Enabled: Helmet + CORS + Rate Limiting`);
  logger.info(`🌐 WebSocket: Socket.io initialized`);
  logger.info(`📡 API Root: http://localhost:${PORT}/api`);
  logger.info(`❤️ Health: http://localhost:${PORT}/api/health`);
});

// =============================
// Graceful Shutdown
// =============================
process.on('SIGINT', async () => {
  logger.info('🛑 Shutting down NIDS backend...');
  await mongoose.connection.close();
  server.close(() => {
    logger.info('✅ Server shutdown complete');
    process.exit(0);
  });
});

module.exports = { app, io };