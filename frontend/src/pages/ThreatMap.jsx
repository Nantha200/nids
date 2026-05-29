import React, { useState, useEffect, useRef } from 'react';
import { useStats } from '../App';

// Simple SVG-based threat visualization
export default function ThreatMap() {
  const { recentPackets } = useStats();
  const [nodes, setNodes] = useState([]);
  const [connections, setConnections] = useState([]);
  const animRef = useRef(0);

  // Build graph from packets
  useEffect(() => {
    const ipMap = {};
    recentPackets.slice(0, 30).forEach(p => {
      if (!ipMap[p.src_ip]) {
        ipMap[p.src_ip] = {
          ip: p.src_ip,
          threat: p.threat_level,
          score: p.threat_score,
          count: 0,
          x: 100 + Math.random() * 700,
          y: 80 + Math.random() * 380
        };
      }
      ipMap[p.src_ip].count++;
      if (p.threat_score > (ipMap[p.src_ip].score || 0)) {
        ipMap[p.src_ip].threat = p.threat_level;
        ipMap[p.src_ip].score = p.threat_score;
      }
    });
    setNodes(Object.values(ipMap).slice(0, 20));
    setConnections(recentPackets.slice(0, 15).map(p => ({
      src: p.src_ip, dst: p.dst_ip, threat: p.threat_level
    })));
  }, [recentPackets]);

  const color = t => t === 'malicious' ? '#f85149' : t === 'suspicious' ? '#e3b341' : '#3fb950';
  const radius = n => Math.min(20, 8 + n.count * 2);

  return (
    <div className="page fade-in">
      <div className="page-header">
        <div>
          <div className="page-title">// NETWORK THREAT MAP</div>
          <div className="page-subtitle">Real-time visualization of active threats and connections</div>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 16 }}>
        <div style={{ display: 'flex', gap: 16, padding: '0 0 12px' }}>
          {['safe', 'suspicious', 'malicious'].map(t => (
            <div key={t} style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <svg width="12" height="12"><circle cx="6" cy="6" r="5" fill={color(t)} opacity={0.8} /></svg>
              <span style={{ fontFamily: 'JetBrains Mono', fontSize: 10, color: '#8b949e', textTransform: 'uppercase' }}>{t}</span>
            </div>
          ))}
          <span style={{ marginLeft: 'auto', fontFamily: 'JetBrains Mono', fontSize: 10, color: '#484f58' }}>
            {nodes.length} active nodes
          </span>
        </div>

        <svg width="100%" height="480" style={{ background: '#0d1117', borderRadius: 8, border: '1px solid #30363d' }}>
          {/* Grid lines */}
          {Array.from({ length: 10 }, (_, i) => (
            <line key={`h${i}`} x1="0" y1={i * 48} x2="100%" y2={i * 48} stroke="#161b22" strokeWidth="1" />
          ))}
          {Array.from({ length: 20 }, (_, i) => (
            <line key={`v${i}`} x1={i * 50} y1="0" x2={i * 50} y2="100%" stroke="#161b22" strokeWidth="1" />
          ))}

          {/* Connections */}
          {connections.map((conn, i) => {
            const src = nodes.find(n => n.ip === conn.src);
            const dst = nodes.find(n => n.ip === conn.dst);
            if (!src || !dst) return null;
            return (
              <line key={i} x1={src.x} y1={src.y} x2={dst.x} y2={dst.y}
                stroke={color(conn.threat)} strokeWidth="0.8" opacity="0.3"
                strokeDasharray={conn.threat !== 'safe' ? '4 4' : undefined}
              />
            );
          })}

          {/* Nodes */}
          {nodes.map((n, i) => (
            <g key={i}>
              {/* Glow ring for malicious */}
              {n.threat === 'malicious' && (
                <circle cx={n.x} cy={n.y} r={radius(n) + 8}
                  fill="none" stroke="#f85149" strokeWidth="1" opacity="0.3">
                  <animate attributeName="r" values={`${radius(n)+6};${radius(n)+12};${radius(n)+6}`} dur="2s" repeatCount="indefinite" />
                  <animate attributeName="opacity" values="0.4;0.1;0.4" dur="2s" repeatCount="indefinite" />
                </circle>
              )}
              <circle cx={n.x} cy={n.y} r={radius(n)} fill={color(n.threat)} opacity="0.8"
                style={{ cursor: 'pointer' }} />
              <text x={n.x} y={n.y + radius(n) + 12}
                textAnchor="middle" fill="#8b949e"
                style={{ fontFamily: 'JetBrains Mono', fontSize: '9px' }}>
                {n.ip}
              </text>
            </g>
          ))}

          {nodes.length === 0 && (
            <text x="50%" y="50%" textAnchor="middle" fill="#484f58"
              style={{ fontFamily: 'JetBrains Mono', fontSize: '14px' }}>
              Start packet capture to see threat map
            </text>
          )}
        </svg>
      </div>

      {/* Top threats table */}
      <div className="card">
        <div className="card-title" style={{ marginBottom: 12 }}>// TOP THREAT SOURCES</div>
        <table className="data-table">
          <thead>
            <tr><th>IP ADDRESS</th><th>THREAT LEVEL</th><th>THREAT SCORE</th><th>PACKET COUNT</th></tr>
          </thead>
          <tbody>
            {nodes.filter(n => n.threat !== 'safe')
              .sort((a, b) => b.score - a.score)
              .slice(0, 10)
              .map((n, i) => (
                <tr key={i}>
                  <td style={{ fontFamily: 'JetBrains Mono', color: color(n.threat) }}>{n.ip}</td>
                  <td><span className={`threat-badge ${n.threat}`}>{n.threat}</span></td>
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <div className="threat-score-bar" style={{ width: 80 }}>
                        <div className={`threat-score-fill ${n.threat}`} style={{ width: `${n.score}%` }} />
                      </div>
                      <span style={{ fontFamily: 'JetBrains Mono', fontSize: 11 }}>{n.score}</span>
                    </div>
                  </td>
                  <td style={{ fontFamily: 'JetBrains Mono' }}>{n.count}</td>
                </tr>
              ))}
            {nodes.filter(n => n.threat !== 'safe').length === 0 && (
              <tr><td colSpan={4} style={{ textAlign: 'center', color: '#484f58', padding: 24 }}>No threats detected</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
