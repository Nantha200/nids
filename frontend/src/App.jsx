import React, {
  createContext, useContext, useEffect, useState, useRef, useCallback
} from 'react';
import { BrowserRouter as Router, Routes, Route, NavLink } from 'react-router-dom';
import { Toaster, toast } from 'react-hot-toast';
import './App.css';

// ─── lazy imports for pages (keeps bundle small) ─────────────────────────────
import Dashboard          from './pages/Dashboard';
import LiveLogs           from './pages/LiveLogs';
import ThreatMap          from './pages/ThreatMap';
import Alerts             from './pages/Alerts';
import FederatedLearning  from './pages/FederatedLearning';
import Blockchain         from './pages/Blockchain';
import ModelExplainability from './pages/ModelExplainability';

// ─── Contexts ─────────────────────────────────────────────────────────────────
export const SocketContext = createContext(null);
export const StatsContext  = createContext(null);
export const useSocket     = () => useContext(SocketContext);
export const useStats      = () => useContext(StatsContext);

// ─── Packet generator (pure frontend – no backend needed) ────────────────────
const ATTACK_IPS   = ['192.168.1.100','10.0.0.5','172.16.0.50','203.0.113.10','45.33.32.156'];
const NORMAL_IPS   = ['192.168.1.1','192.168.1.2','10.10.0.5','8.8.8.8','1.1.1.1','172.217.0.1'];
const PROTOCOLS    = ['TCP','UDP','ICMP'];
const ATTACK_TYPES = ['DDoS','Port Scan','Brute Force','SQL Injection','MITM','DoS','XSS'];
const PORTS        = [80, 443, 22, 21, 8080, 3306, 5432, 27017, 53, 25];

function makePacket() {
  const isAtk   = Math.random() < 0.28;
  const proto   = PROTOCOLS[Math.floor(Math.random() * 3)];
  const score   = isAtk ? 55 + Math.floor(Math.random() * 45)
                        : Math.floor(Math.random() * 35);
  const level   = score >= 70 ? 'malicious' : score >= 40 ? 'suspicious' : 'safe';
  const atype   = isAtk ? ATTACK_TYPES[Math.floor(Math.random() * 7)] : 'None';

  return {
    id          : Math.random().toString(36).slice(2),
    timestamp   : new Date().toISOString(),
    src_ip      : isAtk
                    ? ATTACK_IPS[Math.floor(Math.random() * ATTACK_IPS.length)]
                    : NORMAL_IPS[Math.floor(Math.random() * NORMAL_IPS.length)],
    dst_ip      : `192.168.0.${Math.floor(Math.random() * 254) + 1}`,
    src_port    : Math.floor(Math.random() * 65535),
    dst_port    : PORTS[Math.floor(Math.random() * PORTS.length)],
    protocol    : proto,
    packet_size : Math.floor(Math.random() * 1480) + 20,
    ttl         : Math.floor(Math.random() * 128) + 32,
    flags       : proto === 'TCP'
                    ? ['SYN','ACK','FIN','RST','PSH'][Math.floor(Math.random() * 5)]
                    : '',
    threat_score: score,
    threat_level: level,
    label       : level === 'malicious' ? 'ATTACK' : 'NORMAL',
    attack_type : atype,
    layer1_result: {
      matched : isAtk && Math.random() < 0.6,
      rule    : isAtk ? 'blacklisted_ip' : 'none',
    },
    layer2_result: {
      confidence : +(0.70 + Math.random() * 0.28).toFixed(2),
      prediction : level === 'malicious' ? 'ATTACK' : 'NORMAL',
    },
    layer3_result: {
      anomaly_score : +(score / 100).toFixed(2),
      is_anomaly    : level !== 'safe',
    },
    explanation : score > 60
      ? `High packet_rate + payload_entropy detected. ${atype} pattern matched.`
      : 'Normal traffic within baseline parameters.',
    shap_values : {
      packet_rate         : +(0.28 + Math.random() * 0.15).toFixed(3),
      payload_entropy     : +(0.18 + Math.random() * 0.12).toFixed(3),
      byte_rate           : +(0.15 + Math.random() * 0.10).toFixed(3),
      dst_port            : +(0.10 + Math.random() * 0.08).toFixed(3),
      inter_arrival_time  : +(0.07 + Math.random() * 0.06).toFixed(3),
    },
  };
}

// ─── Nav items ────────────────────────────────────────────────────────────────
const NAV = [
  { path: '/',           icon: '⬡', label: 'Dashboard',   exact: true },
  { path: '/logs',       icon: '⊞', label: 'Live Logs'          },
  { path: '/threats',    icon: '◈', label: 'Threat Map'         },
  { path: '/alerts',     icon: '⚠', label: 'Alerts'             },
  { path: '/federated',  icon: '⬡', label: 'Federated AI'       },
  { path: '/blockchain', icon: '⛓', label: 'Blockchain'         },
  { path: '/explain',    icon: '◉', label: 'XAI / SHAP'         },
];

// ─── Toast styles ─────────────────────────────────────────────────────────────
function ts(type) {
  const clr = {
    success : '#2ea043', error : '#f85149', critical : '#ff4040',
    warning : '#e3b341', info  : '#58a6ff',
  };
  return {
    background  : '#0d1117',
    border      : `1px solid ${clr[type] || '#30363d'}`,
    borderRadius: '6px',
    color       : '#e6edf3',
    fontSize    : '13px',
    fontFamily  : 'JetBrains Mono, monospace',
    padding     : '10px 16px',
  };
}

// ═════════════════════════════════════════════════════════════════════════════
//  APP ROOT
// ═════════════════════════════════════════════════════════════════════════════
export default function App() {
  // ── state ──────────────────────────────────────────────────────────────────
  const [socket,        setSocket]        = useState(null);
  const [connected,     setConnected]     = useState(false);
  const [captureActive, setCaptureActive] = useState(false);
  const [stats, setStats] = useState({
    total_packets : 0,
    attack_packets: 0,
    normal_packets: 0,
    threat_stats  : { safe: 0, suspicious: 0, malicious: 0 },
    blacklisted_count: 0,
  });
  const [recentPackets, setRecentPackets] = useState([]);
  const [recentAlerts,  setRecentAlerts]  = useState([]);

  // ── refs (don't trigger re-renders) ───────────────────────────────────────
  const bufRef      = useRef([]);   // packet ring-buffer
  const simTimer    = useRef(null); // local sim interval
  const captureRef  = useRef(false);// mirror of captureActive for closures

  // ── ingest ONE packet into shared state ───────────────────────────────────
  const ingest = useCallback((pkt) => {
    // update buffer
    bufRef.current.unshift(pkt);
    if (bufRef.current.length > 200) bufRef.current.pop();
    setRecentPackets(prev => [pkt, ...prev].slice(0, 100));

    // update counters
    setStats(prev => {
      const ts2 = { ...prev.threat_stats };
      if      (pkt.threat_level === 'malicious')  ts2.malicious++;
      else if (pkt.threat_level === 'suspicious') ts2.suspicious++;
      else                                         ts2.safe++;

      const blk = prev.blacklisted_count +
        (pkt.threat_level === 'malicious' && Math.random() < 0.12 ? 1 : 0);

      return {
        total_packets : prev.total_packets + 1,
        attack_packets: pkt.threat_level === 'malicious'
                          ? prev.attack_packets + 1 : prev.attack_packets,
        normal_packets: pkt.threat_level === 'safe'
                          ? prev.normal_packets + 1 : prev.normal_packets,
        threat_stats  : ts2,
        blacklisted_count: blk,
      };
    });

    // generate alert for non-safe packets
    if (pkt.threat_level !== 'safe') {
      const sev = pkt.threat_score >= 85 ? 'CRITICAL'
                : pkt.threat_level === 'malicious' ? 'HIGH' : 'MEDIUM';
      const alert = {
        alert_id    : `ALT-${Date.now()}-${Math.random().toString(36).slice(2,6)}`,
        timestamp   : pkt.timestamp,
        severity    : sev,
        title       : `${pkt.attack_type !== 'None' ? pkt.attack_type : 'Suspicious'} from ${pkt.src_ip}`,
        src_ip      : pkt.src_ip,
        dst_ip      : pkt.dst_ip,
        threat_score: pkt.threat_score,
        attack_type : pkt.attack_type,
        resolved    : false,
      };
      setRecentAlerts(prev => [alert, ...prev].slice(0, 50));
      if (sev === 'CRITICAL') {
        toast.error(`🚨 ${alert.title}`, { duration: 4000, style: ts('critical') });
      }
    }
  }, []);

  // ── start / stop the local frontend simulator ──────────────────────────────
  const startSim = useCallback(() => {
    if (simTimer.current) return; // already running
    simTimer.current = setInterval(() => {
      if (captureRef.current) ingest(makePacket());
    }, 450); // ~2.2 packets/second
  }, [ingest]);

  const stopSim = useCallback(() => {
    if (simTimer.current) {
      clearInterval(simTimer.current);
      simTimer.current = null;
    }
  }, []);

  // ── try to connect to backend socket (best-effort, not required) ──────────
  useEffect(() => {
    // dynamic import so missing package doesn't crash the app
    let s = null;
    try {
      const { io } = require('socket.io-client');
      const url    = process.env.REACT_APP_API_URL
                  || (window.location.port === '3000'
                        ? `http://${window.location.hostname}:5000`
                        : window.location.origin);

      s = io(url, {
        transports           : ['websocket', 'polling'],
        reconnectionAttempts : 10,
        reconnectionDelay    : 3000,
        timeout              : 5000,
      });

      s.on('connect', () => {
        setConnected(true);
        setSocket(s);
        toast.success('🔌 Backend connected', { style: ts('success') });
      });

      s.on('disconnect', () => {
        setConnected(false);
      });

      s.on('connect_error', () => {
        setConnected(false);
      });

      // Real backend packets — they take priority over local sim
      // (local sim auto-pauses because captureRef stays true but we call stopSim)
      s.on('packet', (pkt) => {
        stopSim(); // backend is sending — no need for frontend sim
        ingest(pkt);
      });

      s.on('stats_update', (data) => {
        // only use server stats when backend is actually delivering packets
        if (bufRef.current.length > 0 && bufRef.current[0].id === undefined) {
          setStats(data);
        }
      });

      s.on('new_alert', (alert) => {
        setRecentAlerts(prev => [alert, ...prev].slice(0, 50));
        if (alert.severity === 'CRITICAL' || alert.severity === 'HIGH') {
          toast.error(`🚨 ${alert.title}`, { duration: 5000, style: ts('critical') });
        }
      });

      s.on('ip_blocked', ({ ip, reason }) => {
        setStats(prev => ({ ...prev, blacklisted_count: prev.blacklisted_count + 1 }));
        toast(`🛡️ Blocked: ${ip} (${reason})`, { duration: 4000, style: ts('warning') });
      });

      s.on('federated_update', ({ round, total_rounds, aggregated_accuracy }) => {
        toast(
          `🤖 FL Round ${round}/${total_rounds} — Acc: ${(aggregated_accuracy * 100).toFixed(1)}%`,
          { style: ts('info'), duration: 3000 }
        );
      });

      s.on('capture_status', ({ active }) => {
        // sync button state with backend
        if (!active && captureRef.current) {
          captureRef.current = false;
          setCaptureActive(false);
          stopSim();
        }
      });
    } catch (_) {
      // socket.io-client not installed — purely frontend mode
    }

    return () => {
      if (s) s.disconnect();
      stopSim();
    };
  }, [ingest, stopSim]);

  // ── PUBLIC toggle function (called by Dashboard button) ───────────────────
  const toggleCapture = useCallback(async (wantActive) => {
    captureRef.current = wantActive;
    setCaptureActive(wantActive);

    if (wantActive) {
      // ① Start local simulator IMMEDIATELY — don't wait for backend
      startSim();

      // ② Also notify backend (fire-and-forget)
      try {
        await fetch('/api/capture/start', {
          method : 'POST',
          headers: { 'Content-Type': 'application/json' },
          body   : JSON.stringify({ rate: 3 }),
          signal : AbortSignal.timeout(3000),
        });
      } catch (_) { /* backend offline — local sim covers it */ }

    } else {
      // Stop local sim and notify backend
      stopSim();
      try {
        await fetch('/api/capture/stop', {
          method : 'POST',
          signal : AbortSignal.timeout(3000),
        });
      } catch (_) { /* ignore */ }
    }
  }, [startSim, stopSim]);

  // ── cleanup on unmount ─────────────────────────────────────────────────────
  useEffect(() => {
    return () => {
      captureRef.current = false;
      stopSim();
    };
  }, [stopSim]);

  // ── render ─────────────────────────────────────────────────────────────────
  return (
    <SocketContext.Provider
      value={{ socket, connected, captureActive, setCaptureActive: toggleCapture }}
    >
      <StatsContext.Provider value={{ stats, recentPackets, recentAlerts }}>
        <Router>
          <div className="app-shell">

            {/* ── Sidebar ── */}
            <aside className="sidebar">
              <div className="sidebar-brand">
                <span className="brand-icon">⬡</span>
                <div className="brand-text">
                  <span className="brand-name">NIDS</span>
                  <span className="brand-sub">Neural Intrusion Detection</span>
                </div>
              </div>

              <div className="connection-badge">
                <span className={`dot ${connected ? 'dot-green' : 'dot-red'}`} />
                <span>{connected ? 'ONLINE' : 'OFFLINE'}</span>
              </div>

              <nav className="sidebar-nav">
                {NAV.map(({ path, icon, label, exact }) => (
                  <NavLink
                    key={path}
                    to={path}
                    end={exact}
                    className={({ isActive }) =>
                      `nav-item ${isActive ? 'nav-active' : ''}`}
                  >
                    <span className="nav-icon">{icon}</span>
                    <span className="nav-label">{label}</span>
                  </NavLink>
                ))}
              </nav>

              <div className="sidebar-footer">
                <div className="sidebar-stat">
                  <span className="stat-label">PACKETS</span>
                  <span className="stat-val cyan">
                    {stats.total_packets.toLocaleString()}
                  </span>
                </div>
                <div className="sidebar-stat">
                  <span className="stat-label">THREATS</span>
                  <span className="stat-val red">
                    {stats.attack_packets.toLocaleString()}
                  </span>
                </div>
                <div className="sidebar-stat">
                  <span className="stat-label">MODE</span>
                  <span className="stat-val" style={{
                    color: connected ? '#3fb950' : '#e3b341',
                    fontSize: 10,
                  }}>
                    {connected ? 'BACKEND' : 'SIMULATED'}
                  </span>
                </div>
              </div>
            </aside>

            {/* ── Main content ── */}
            <main className="main-content">
              <Routes>
                <Route path="/"           element={<Dashboard />} />
                <Route path="/logs"       element={<LiveLogs />} />
                <Route path="/threats"    element={<ThreatMap />} />
                <Route path="/alerts"     element={<Alerts />} />
                <Route path="/federated"  element={<FederatedLearning />} />
                <Route path="/blockchain" element={<Blockchain />} />
                <Route path="/explain"    element={<ModelExplainability />} />
              </Routes>
            </main>

          </div>
          <Toaster position="bottom-right" />
        </Router>
      </StatsContext.Provider>
    </SocketContext.Provider>
  );
}
