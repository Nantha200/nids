// ============================================================
//  LiveLogs.jsx
// ============================================================
import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { useStats } from '../App';

export function LiveLogs() {
  const { recentPackets } = useStats();
  const [filter, setFilter] = useState('all');
  const [search, setSearch] = useState('');

  const filtered = recentPackets.filter(p => {
    if (filter !== 'all' && p.threat_level !== filter) return false;
    if (search && !p.src_ip?.includes(search) && !p.attack_type?.toLowerCase().includes(search.toLowerCase())) return false;
    return true;
  });

  return (
    <div className="page fade-in">
      <div className="page-header">
        <div>
          <div className="page-title">// LIVE PACKET LOGS</div>
          <div className="page-subtitle">Real-time packet stream with ML classification</div>
        </div>
        <button className="btn btn-ghost" onClick={() => window.open('/api/export/csv')}>⬇ EXPORT</button>
      </div>

      <div style={{ display: 'flex', gap: 10, marginBottom: 16 }}>
        {['all', 'safe', 'suspicious', 'malicious'].map(f => (
          <button key={f} className={`btn ${filter === f ? 'btn-primary' : 'btn-ghost'}`}
            style={{ padding: '6px 14px' }} onClick={() => setFilter(f)}>
            {f.toUpperCase()}
          </button>
        ))}
        <input value={search} onChange={e => setSearch(e.target.value)}
          placeholder="Filter by IP or attack type..."
          style={{
            background: '#0d1117', border: '1px solid #30363d', borderRadius: 4,
            color: '#e6edf3', padding: '6px 12px', fontFamily: 'JetBrains Mono', fontSize: 12,
            marginLeft: 'auto', width: 280
          }} />
      </div>

      <div className="card">
        <div style={{ overflowX: 'auto' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>TIME</th><th>SRC IP</th><th>DST IP</th><th>PROTO</th>
                <th>SIZE</th><th>FLAGS</th><th>THREAT</th><th>SCORE</th>
                <th>ATTACK TYPE</th><th>LAYER1</th><th>ML CONF</th><th>EXPLANATION</th>
              </tr>
            </thead>
            <tbody>
              {filtered.slice(0, 50).map((p, i) => (
                <tr key={i} className={`row-${p.threat_level}`}>
                  <td style={{ whiteSpace: 'nowrap' }}>{new Date(p.timestamp).toLocaleTimeString()}</td>
                  <td style={{ fontFamily: 'JetBrains Mono', color: p.threat_level === 'malicious' ? '#f85149' : undefined }}>{p.src_ip}</td>
                  <td style={{ fontFamily: 'JetBrains Mono' }}>{p.dst_ip}</td>
                  <td><span className={`tag tag-${p.protocol?.toLowerCase()}`}>{p.protocol}</span></td>
                  <td>{p.packet_size}B</td>
                  <td style={{ fontFamily: 'JetBrains Mono', fontSize: 10 }}>{p.flags || '-'}</td>
                  <td><span className={`threat-badge ${p.threat_level}`}>{p.threat_level}</span></td>
                  <td>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <div className="threat-score-bar" style={{ width: 50 }}>
                        <div className={`threat-score-fill ${p.threat_level}`} style={{ width: `${p.threat_score}%` }} />
                      </div>
                      <span style={{ fontFamily: 'JetBrains Mono', fontSize: 11 }}>{p.threat_score}</span>
                    </div>
                  </td>
                  <td style={{ color: p.attack_type !== 'None' ? '#f85149' : '#484f58' }}>{p.attack_type}</td>
                  <td style={{ fontFamily: 'JetBrains Mono', fontSize: 10, color: p.layer1_result?.matched ? '#f85149' : '#3fb950' }}>
                    {p.layer1_result?.matched ? '⚠ MATCH' : '✓ CLEAR'}
                  </td>
                  <td style={{ fontFamily: 'JetBrains Mono', fontSize: 10 }}>
                    {p.layer2_result?.confidence ? `${(p.layer2_result.confidence * 100).toFixed(0)}%` : '-'}
                  </td>
                  <td style={{ fontSize: 10, maxWidth: 200, color: '#8b949e' }}>{p.explanation?.slice(0, 60) || '-'}</td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr><td colSpan={12} style={{ textAlign: 'center', color: '#484f58', padding: 40 }}>No packets match filter</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
export default LiveLogs;
