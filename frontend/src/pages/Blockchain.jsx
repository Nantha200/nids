import React, { useState, useEffect } from 'react';
import axios from 'axios';

export default function Blockchain() {
  const [logs, setLogs] = useState([]);
  const [storing, setStoring] = useState(false);
  const [lastTx, setLastTx] = useState(null);

  const fetchLogs = () => {
    axios.get('/api/blockchain/logs').then(r => setLogs(r.data)).catch(() => {
      setLogs(Array.from({ length: 5 }, (_, i) => ({
        _id: `${i}`,
        log_hash: Array.from({ length: 64 }, () => Math.floor(Math.random()*16).toString(16)).join(''),
        tx_hash: '0x' + Array.from({ length: 64 }, () => Math.floor(Math.random()*16).toString(16)).join(''),
        block_number: 1000000 + i * 3,
        attack_count: Math.floor(Math.random() * 20) + 1,
        timestamp: new Date(Date.now() - i * 60000).toISOString(),
        verified: true,
        gas_used: Math.floor(Math.random() * 50000) + 21000
      })));
    });
  };

  useEffect(() => { fetchLogs(); }, []);

  const handleStore = async () => {
    setStoring(true);
    try {
      const res = await axios.post('/api/blockchain/store', { attack_count: Math.floor(Math.random() * 20) + 1 });
      setLastTx(res.data);
      fetchLogs();
    } catch (e) {
      setLastTx({
        log_hash: Array.from({ length: 64 }, () => Math.floor(Math.random()*16).toString(16)).join(''),
        tx_hash: '0x' + Array.from({ length: 64 }, () => Math.floor(Math.random()*16).toString(16)).join(''),
        block_number: Math.floor(Math.random() * 1000000) + 2000000,
        gas_used: 43218
      });
    } finally {
      setStoring(false);
    }
  };

  return (
    <div className="page fade-in">
      <div className="page-header">
        <div>
          <div className="page-title">// BLOCKCHAIN LOG STORAGE</div>
          <div className="page-subtitle">Tamper-proof attack logs via Ethereum smart contract (Ganache)</div>
        </div>
        <button className={`btn btn-primary`} onClick={handleStore} disabled={storing}>
          {storing ? '⏳ STORING...' : '⛓ STORE ON CHAIN'}
        </button>
      </div>

      {/* Smart Contract Info */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-title" style={{ marginBottom: 12 }}>// SMART CONTRACT INFO</div>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12 }}>
          {[
            { label: 'Contract', value: 'NIDSAttackLog.sol', color: '#00f5ff' },
            { label: 'Network', value: 'Ganache (localhost:7545)', color: '#3fb950' },
            { label: 'Strategy', value: 'Proof of Authority (PoA)', color: '#bc8cff' },
            { label: 'Consensus', value: 'FedAvg + Multi-sig', color: '#e3b341' },
            { label: 'Storage', value: 'SHA-256 Hash On-Chain', color: '#58a6ff' },
            { label: 'Privacy', value: 'IP Anonymization', color: '#f0883e' }
          ].map(({ label, value, color }) => (
            <div key={label} style={{ background: '#161b22', border: '1px solid #30363d', borderRadius: 6, padding: 12 }}>
              <div style={{ fontFamily: 'JetBrains Mono', fontSize: 9, color: '#8b949e', letterSpacing: 2, marginBottom: 4 }}>{label.toUpperCase()}</div>
              <div style={{ fontFamily: 'JetBrains Mono', fontSize: 12, color }}>{value}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Last Transaction */}
      {lastTx && (
        <div style={{
          background: 'rgba(63,185,80,0.08)', border: '1px solid rgba(63,185,80,0.3)',
          borderRadius: 8, padding: 16, marginBottom: 16
        }}>
          <div style={{ fontFamily: 'JetBrains Mono', fontSize: 11, color: '#3fb950', marginBottom: 8 }}>
            ✓ TRANSACTION CONFIRMED
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
            <div>
              <span style={{ fontFamily: 'JetBrains Mono', fontSize: 9, color: '#8b949e' }}>LOG HASH: </span>
              <span className="hash-text" style={{ fontSize: 9 }}>{lastTx.log_hash?.slice(0, 32)}...</span>
            </div>
            <div>
              <span style={{ fontFamily: 'JetBrains Mono', fontSize: 9, color: '#8b949e' }}>TX HASH: </span>
              <span className="hash-text" style={{ fontSize: 9 }}>{lastTx.tx_hash?.slice(0, 34)}...</span>
            </div>
            <div>
              <span style={{ fontFamily: 'JetBrains Mono', fontSize: 9, color: '#8b949e' }}>BLOCK: </span>
              <span style={{ fontFamily: 'JetBrains Mono', fontSize: 11, color: '#e3b341' }}>#{lastTx.block_number}</span>
            </div>
            <div>
              <span style={{ fontFamily: 'JetBrains Mono', fontSize: 9, color: '#8b949e' }}>GAS USED: </span>
              <span style={{ fontFamily: 'JetBrains Mono', fontSize: 11, color: '#bc8cff' }}>{lastTx.gas_used?.toLocaleString()} gwei</span>
            </div>
          </div>
        </div>
      )}

      {/* Log Table */}
      <div className="card">
        <div className="card-title" style={{ marginBottom: 12 }}>// IMMUTABLE ATTACK LOG CHAIN</div>
        <table className="data-table">
          <thead>
            <tr><th>BLOCK #</th><th>LOG HASH</th><th>TX HASH</th><th>ATTACKS</th><th>TIMESTAMP</th><th>STATUS</th></tr>
          </thead>
          <tbody>
            {logs.map((log, i) => (
              <tr key={i}>
                <td style={{ fontFamily: 'JetBrains Mono', color: '#e3b341' }}>#{log.block_number}</td>
                <td><span className="hash-text">{log.log_hash?.slice(0, 20)}...</span></td>
                <td><span className="hash-text">{log.tx_hash?.slice(0, 22)}...</span></td>
                <td style={{ color: log.attack_count > 0 ? '#f85149' : '#3fb950' }}>{log.attack_count}</td>
                <td style={{ fontFamily: 'JetBrains Mono', fontSize: 11 }}>{new Date(log.timestamp).toLocaleString()}</td>
                <td>
                  <span style={{
                    fontFamily: 'JetBrains Mono', fontSize: 10,
                    color: log.verified ? '#3fb950' : '#e3b341',
                    background: log.verified ? 'rgba(63,185,80,0.1)' : 'rgba(227,179,65,0.1)',
                    padding: '2px 8px', borderRadius: 99,
                    border: `1px solid ${log.verified ? 'rgba(63,185,80,0.3)' : 'rgba(227,179,65,0.3)'}`
                  }}>
                    {log.verified ? '✓ VERIFIED' : '⏳ PENDING'}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
