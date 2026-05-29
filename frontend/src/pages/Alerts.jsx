import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { useStats } from '../App';

const SEV_COLORS = { CRITICAL: '#f85149', HIGH: '#f0883e', MEDIUM: '#e3b341', LOW: '#58a6ff' };

export default function Alerts() {
  const { recentAlerts } = useStats();
  const [blacklist, setBlacklist] = useState([]);
  const [tab, setTab] = useState('alerts');

  useEffect(() => {
    axios.get('/api/alerts/blacklist').then(r => setBlacklist(r.data)).catch(() => {
      setBlacklist([
        { ip_address: '10.0.0.5', reason: 'DDoS', threat_score: 95, blocked_at: new Date().toISOString() },
        { ip_address: '203.0.113.10', reason: 'Brute Force', threat_score: 87, blocked_at: new Date().toISOString() }
      ]);
    });
  }, []);

  return (
    <div className="page fade-in">
      <div className="page-header">
        <div>
          <div className="page-title">// SECURITY ALERTS</div>
          <div className="page-subtitle">Auto-generated threat alerts and blocked IPs</div>
        </div>
      </div>

      <div style={{ display: 'flex', gap: 8, marginBottom: 16 }}>
        {['alerts', 'blacklist'].map(t => (
          <button key={t} className={`btn ${tab === t ? 'btn-primary' : 'btn-ghost'}`}
            onClick={() => setTab(t)}>
            {t === 'alerts' ? `⚠ ALERTS (${recentAlerts.length})` : `🛡 BLACKLIST (${blacklist.length})`}
          </button>
        ))}
      </div>

      {tab === 'alerts' && (
        <div className="card">
          <table className="data-table">
            <thead>
              <tr><th>TIME</th><th>SEVERITY</th><th>TITLE</th><th>SRC IP</th><th>SCORE</th><th>STATUS</th></tr>
            </thead>
            <tbody>
              {recentAlerts.slice(0, 40).map((a, i) => (
                <tr key={i}>
                  <td style={{ whiteSpace: 'nowrap' }}>{new Date(a.timestamp).toLocaleTimeString()}</td>
                  <td>
                    <span style={{
                      fontFamily: 'JetBrains Mono', fontSize: 10, fontWeight: 700,
                      color: SEV_COLORS[a.severity] || '#8b949e',
                      background: `${SEV_COLORS[a.severity]}20`,
                      padding: '2px 8px', borderRadius: 99,
                      border: `1px solid ${SEV_COLORS[a.severity]}40`
                    }}>{a.severity}</span>
                  </td>
                  <td>{a.title}</td>
                  <td style={{ fontFamily: 'JetBrains Mono', color: '#f85149' }}>{a.src_ip}</td>
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <div className="threat-score-bar" style={{ width: 50 }}>
                        <div className="threat-score-fill malicious" style={{ width: `${a.threat_score}%` }} />
                      </div>
                      <span style={{ fontFamily: 'JetBrains Mono', fontSize: 11 }}>{a.threat_score}</span>
                    </div>
                  </td>
                  <td>
                    <span style={{
                      fontFamily: 'JetBrains Mono', fontSize: 10,
                      color: a.resolved ? '#3fb950' : '#f85149'
                    }}>{a.resolved ? '✓ RESOLVED' : '● ACTIVE'}</span>
                  </td>
                </tr>
              ))}
              {recentAlerts.length === 0 && (
                <tr><td colSpan={6} style={{ textAlign: 'center', color: '#484f58', padding: 40 }}>No alerts yet</td></tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {tab === 'blacklist' && (
        <div className="card">
          <table className="data-table">
            <thead>
              <tr><th>IP ADDRESS</th><th>REASON</th><th>THREAT SCORE</th><th>BLOCKED AT</th><th>STATUS</th></tr>
            </thead>
            <tbody>
              {blacklist.map((ip, i) => (
                <tr key={i}>
                  <td style={{ fontFamily: 'JetBrains Mono', color: '#f85149' }}>{ip.ip_address}</td>
                  <td>{ip.reason}</td>
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <div className="threat-score-bar" style={{ width: 60 }}>
                        <div className="threat-score-fill malicious" style={{ width: `${ip.threat_score}%` }} />
                      </div>
                      <span style={{ fontFamily: 'JetBrains Mono', fontSize: 11 }}>{ip.threat_score}</span>
                    </div>
                  </td>
                  <td>{new Date(ip.blocked_at).toLocaleString()}</td>
                  <td><span className="threat-badge malicious">🛡 BLOCKED</span></td>
                </tr>
              ))}
              {blacklist.length === 0 && (
                <tr><td colSpan={5} style={{ textAlign: 'center', color: '#484f58', padding: 40 }}>No IPs blocked</td></tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
