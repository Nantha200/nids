import React, { useState, useEffect, useRef } from 'react';
import {
  AreaChart, Area, PieChart, Pie, Cell,
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer
} from 'recharts';
import { useSocket, useStats } from '../App';

// ─── custom tooltip ────────────────────────────────────────────────────────
function CustomTip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return (
    <div style={{
      background:'#161b22', border:'1px solid #30363d', borderRadius:6,
      padding:'8px 12px', fontFamily:'JetBrains Mono', fontSize:11,
    }}>
      <p style={{ color:'#8b949e', marginBottom:4 }}>{label}</p>
      {payload.map((p, i) => (
        <p key={i} style={{ color: p.color }}>{p.name}: {p.value}</p>
      ))}
    </div>
  );
}

// ─── threat gauge (SVG) ────────────────────────────────────────────────────
function ThreatGauge({ score }) {
  const lvl   = score >= 70 ? 'malicious' : score >= 40 ? 'suspicious' : 'safe';
  const color = lvl === 'malicious' ? '#f85149' : lvl === 'suspicious' ? '#e3b341' : '#3fb950';
  const circ  = 2 * Math.PI * 42;
  const dash  = Math.min(1, score / 100) * circ;

  return (
    <div style={{ display:'flex', flexDirection:'column', alignItems:'center', gap:8 }}>
      <svg width="110" height="110" viewBox="0 0 110 110">
        <defs>
          <filter id="glow2">
            <feGaussianBlur stdDeviation="3" result="blur"/>
            <feMerge><feMergeNode in="blur"/><feMergeNode in="SourceGraphic"/></feMerge>
          </filter>
        </defs>
        <circle cx="55" cy="55" r="42" fill="none" stroke="#1c2128" strokeWidth="8"/>
        <circle cx="55" cy="55" r="42" fill="none" stroke={color} strokeWidth="8"
          strokeDasharray={`${dash} ${circ}`} strokeLinecap="round"
          transform="rotate(-90 55 55)" filter="url(#glow2)"
          style={{ transition:'stroke-dasharray 0.5s ease, stroke 0.3s ease' }}
        />
        <text x="55" y="50" textAnchor="middle" fill={color}
          style={{ fontFamily:'JetBrains Mono', fontWeight:700, fontSize:20 }}>
          {Math.round(score)}
        </text>
        <text x="55" y="65" textAnchor="middle" fill="#8b949e"
          style={{ fontFamily:'JetBrains Mono', fontSize:10 }}>
          / 100
        </text>
      </svg>
      <span className={`threat-badge ${lvl}`}>{lvl.toUpperCase()}</span>
    </div>
  );
}

const PIE_COLORS   = ['#3fb950', '#e3b341', '#f85149'];
const PROTO_COLORS = { TCP:'#58a6ff', UDP:'#bc8cff', ICMP:'#e3b341' };

export default function Dashboard() {
  const { captureActive, setCaptureActive } = useSocket();
  const { stats, recentPackets }            = useStats();

  // ── time-series for the area chart ─────────────────────────────────────
  const [series, setSeries] = useState(
    Array.from({ length: 30 }, (_, i) => ({ t: i, normal: 0, attack: 0 }))
  );
  const [avgScore,    setAvgScore]    = useState(0);
  const [protoCounts, setProtoCounts] = useState([]);
  const [atkCounts,   setAtkCounts]   = useState([]);

  // update derived state whenever recentPackets changes
  useEffect(() => {
    if (!recentPackets.length) return;

    // avg threat score from last 10 packets
    const top10 = recentPackets.slice(0, 10);
    setAvgScore(Math.round(top10.reduce((a, p) => a + (p.threat_score || 0), 0) / top10.length));

    // time-series: append newest point
    const newest = recentPackets[0];
    setSeries(prev => {
      const next = [...prev.slice(1), {
        t       : prev[prev.length - 1].t + 1,
        normal  : newest.threat_level === 'safe'       ? 1 : 0,
        attack  : newest.threat_level === 'malicious'  ? 1 : 0,
        suspicious: newest.threat_level === 'suspicious' ? 1 : 0,
      }];
      return next;
    });

    // protocol distribution
    const pc = {};
    recentPackets.slice(0, 60).forEach(p => {
      pc[p.protocol] = (pc[p.protocol] || 0) + 1;
    });
    setProtoCounts(Object.entries(pc).map(([name, value]) => ({ name, value })));

    // attack type distribution
    const ac = {};
    recentPackets.forEach(p => {
      if (p.attack_type && p.attack_type !== 'None')
        ac[p.attack_type] = (ac[p.attack_type] || 0) + 1;
    });
    setAtkCounts(
      Object.entries(ac).sort((a,b) => b[1]-a[1]).slice(0,6)
        .map(([name, value]) => ({ name, value }))
    );
  }, [recentPackets]);

  // ── capture toggle ────────────────────────────────────────────────────
  const handleCapture = () => {
    // setCaptureActive is actually toggleCapture from App.jsx
    setCaptureActive(!captureActive);
  };

  const attackRate = stats.total_packets > 0
    ? ((stats.attack_packets / stats.total_packets) * 100).toFixed(1)
    : '0';

  const pieData = [
    { name: 'Safe',       value: stats.threat_stats?.safe       || 0 },
    { name: 'Suspicious', value: stats.threat_stats?.suspicious  || 0 },
    { name: 'Malicious',  value: stats.threat_stats?.malicious   || 0 },
  ];

  return (
    <div className="page fade-in">

      {/* ── page header ── */}
      <div className="page-header">
        <div>
          <div className="page-title">// THREAT INTELLIGENCE CENTER</div>
          <div className="page-subtitle">
            Real-Time Multi-Layer Network Intrusion Detection
          </div>
        </div>
        <div style={{ display:'flex', alignItems:'center', gap:12 }}>
          {captureActive && (
            <span className="live-indicator">
              <span className="dot dot-green"/>LIVE
            </span>
          )}
          <button
            className={`btn ${captureActive ? 'btn-danger' : 'btn-primary'}`}
            onClick={handleCapture}
          >
            {captureActive ? '⏹ STOP CAPTURE' : '▶ START CAPTURE'}
          </button>
          <button
            className="btn btn-ghost"
            onClick={() => window.open('/api/export/csv', '_blank')}
          >
            ⬇ EXPORT CSV
          </button>
        </div>
      </div>

      {/* ── stat cards ── */}
      <div className="stat-grid">
        {[
          { label:'Total Packets',  val:stats.total_packets.toLocaleString(),  cls:'cyan',   icon:'◈' },
          { label:'Attack Packets', val:stats.attack_packets.toLocaleString(), cls:'red',    icon:'⚠' },
          { label:'Normal Packets', val:stats.normal_packets.toLocaleString(), cls:'green',  icon:'✓' },
          { label:'Attack Rate',    val:`${attackRate}%`,                      cls:'orange', icon:'⬡' },
          { label:'Blocked IPs',    val:stats.blacklisted_count || 0,          cls:'purple', icon:'🛡' },
          { label:'Suspicious',     val:stats.threat_stats?.suspicious || 0,   cls:'blue',   icon:'◉' },
        ].map(({ label, val, cls, icon }) => (
          <div key={label} className={`stat-card ${cls}`}>
            <span className="stat-icon">{icon}</span>
            <div className={`stat-number ${cls}`}>{val}</div>
            <div className="stat-desc">{label}</div>
          </div>
        ))}
      </div>

      {/* ── charts row 1: traffic + threat distribution ── */}
      <div className="grid-12" style={{ marginBottom:16 }}>
        <div className="card">
          <div className="card-header">
            <span className="card-title">// REAL-TIME TRAFFIC FLOW</span>
            <span style={{ fontFamily:'JetBrains Mono', fontSize:10, color:'#8b949e' }}>
              LAST 30 EVENTS
            </span>
          </div>
          <ResponsiveContainer width="100%" height={200}>
            <AreaChart data={series} margin={{ top:5, right:10, left:-20, bottom:0 }}>
              <defs>
                <linearGradient id="gn" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%"  stopColor="#3fb950" stopOpacity={0.3}/>
                  <stop offset="95%" stopColor="#3fb950" stopOpacity={0}/>
                </linearGradient>
                <linearGradient id="ga" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%"  stopColor="#f85149" stopOpacity={0.3}/>
                  <stop offset="95%" stopColor="#f85149" stopOpacity={0}/>
                </linearGradient>
              </defs>
              <XAxis dataKey="t" hide/>
              <YAxis tick={{ fill:'#8b949e', fontSize:10 }}/>
              <Tooltip content={<CustomTip/>}/>
              <Area type="monotone" dataKey="normal"
                name="Normal" stroke="#3fb950" fill="url(#gn)" strokeWidth={1.5}/>
              <Area type="monotone" dataKey="attack"
                name="Attack" stroke="#f85149" fill="url(#ga)" strokeWidth={1.5}/>
            </AreaChart>
          </ResponsiveContainer>
        </div>

        <div className="card" style={{ display:'flex', flexDirection:'column', gap:12 }}>
          <div className="card-header" style={{ marginBottom:0 }}>
            <span className="card-title">// THREAT DISTRIBUTION</span>
          </div>
          <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between' }}>
            <ThreatGauge score={avgScore}/>
            <ResponsiveContainer width="55%" height={130}>
              <PieChart>
                <Pie data={pieData} cx="50%" cy="50%"
                  innerRadius={35} outerRadius={55}
                  dataKey="value" paddingAngle={3}>
                  {pieData.map((_, i) => (
                    <Cell key={i} fill={PIE_COLORS[i]}/>
                  ))}
                </Pie>
                <Tooltip content={<CustomTip/>}/>
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div style={{ display:'flex', gap:10, flexWrap:'wrap' }}>
            {pieData.map((d, i) => (
              <div key={i} style={{ display:'flex', alignItems:'center', gap:5 }}>
                <span style={{
                  width:8, height:8, borderRadius:'50%',
                  background:PIE_COLORS[i], display:'block',
                }}/>
                <span style={{
                  fontFamily:'JetBrains Mono', fontSize:10, color:'#8b949e',
                }}>
                  {d.name}: {d.value}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* ── charts row 2: protocol + attack types ── */}
      <div className="grid-2" style={{ marginBottom:16 }}>
        <div className="card">
          <div className="card-header">
            <span className="card-title">// PROTOCOL DISTRIBUTION</span>
          </div>
          <ResponsiveContainer width="100%" height={160}>
            <BarChart data={protoCounts} margin={{ top:5, right:10, left:-20, bottom:0 }}>
              <XAxis dataKey="name"
                tick={{ fill:'#8b949e', fontFamily:'JetBrains Mono', fontSize:11 }}/>
              <YAxis tick={{ fill:'#8b949e', fontSize:11 }}/>
              <Tooltip content={<CustomTip/>}/>
              <Bar dataKey="value" radius={[3,3,0,0]}>
                {protoCounts.map((entry, i) => (
                  <Cell key={i} fill={PROTO_COLORS[entry.name] || '#8b949e'}/>
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="card">
          <div className="card-header">
            <span className="card-title">// ATTACK TYPES DETECTED</span>
          </div>
          {atkCounts.length === 0 ? (
            <div style={{
              textAlign:'center', color:'#484f58',
              fontFamily:'JetBrains Mono', fontSize:12, padding:40,
            }}>
              {captureActive ? 'Waiting for attacks...' : 'Start capture to detect attacks'}
            </div>
          ) : (
            <ResponsiveContainer width="100%" height={160}>
              <BarChart data={atkCounts} layout="vertical"
                margin={{ left:70, right:10, top:5, bottom:0 }}>
                <XAxis type="number"
                  tick={{ fill:'#8b949e', fontSize:10 }}/>
                <YAxis type="category" dataKey="name"
                  tick={{ fill:'#8b949e', fontFamily:'JetBrains Mono', fontSize:10 }}/>
                <Tooltip content={<CustomTip/>}/>
                <Bar dataKey="value" fill="#f85149" radius={[0,3,3,0]}/>
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* ── live packet table ── */}
      <div className="card">
        <div className="card-header">
          <span className="card-title">// LIVE PACKET FEED</span>
          {captureActive && (
            <span className="live-indicator">
              <span className="dot dot-green"/>STREAMING
            </span>
          )}
        </div>
        <div style={{ overflowX:'auto' }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>TIMESTAMP</th>
                <th>SRC IP</th>
                <th>DST IP</th>
                <th>PROTO</th>
                <th>SIZE</th>
                <th>PORT</th>
                <th>THREAT</th>
                <th>SCORE</th>
                <th>TYPE</th>
              </tr>
            </thead>
            <tbody>
              {recentPackets.slice(0, 14).map((p, i) => (
                <tr key={i} className={`row-${p.threat_level}`}>
                  <td>{new Date(p.timestamp).toLocaleTimeString()}</td>
                  <td style={{ fontFamily:'JetBrains Mono' }}>{p.src_ip}</td>
                  <td style={{ fontFamily:'JetBrains Mono' }}>{p.dst_ip}</td>
                  <td>
                    <span className={`tag tag-${(p.protocol||'').toLowerCase()}`}>
                      {p.protocol}
                    </span>
                  </td>
                  <td>{p.packet_size}B</td>
                  <td>{p.dst_port}</td>
                  <td>
                    <span className={`threat-badge ${p.threat_level}`}>
                      {p.threat_level}
                    </span>
                  </td>
                  <td>
                    <div style={{ display:'flex', alignItems:'center', gap:8 }}>
                      <div className="threat-score-bar" style={{ width:60 }}>
                        <div
                          className={`threat-score-fill ${p.threat_level}`}
                          style={{ width:`${p.threat_score || 0}%` }}
                        />
                      </div>
                      <span style={{ fontFamily:'JetBrains Mono', fontSize:11 }}>
                        {p.threat_score || 0}
                      </span>
                    </div>
                  </td>
                  <td style={{ color: p.attack_type !== 'None' ? '#f85149' : '#8b949e' }}>
                    {p.attack_type || 'None'}
                  </td>
                </tr>
              ))}
              {recentPackets.length === 0 && (
                <tr>
                  <td colSpan={9} style={{
                    textAlign:'center', color:'#484f58', padding:40,
                    fontFamily:'JetBrains Mono', fontSize:13,
                  }}>
                    {captureActive
                      ? '⏳ Generating packets...'
                      : '▶ Click START CAPTURE to begin'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
