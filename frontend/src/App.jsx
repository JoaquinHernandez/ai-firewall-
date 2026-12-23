import { useEffect, useState } from "react";

const API = "http://127.0.0.1:4001/api";

export default function App() {
  const [status, setStatus] = useState(null);
  const [apiKey, setApiKey] = useState("");
  const [manualIp, setManualIp] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const headers = () => ({
    "Content-Type": "application/json",
    ...(apiKey ? { "X-API-Key": apiKey } : {})
  });

  const fetchStatus = async () => {
    try {
      const res = await fetch(`${API}/status`);
      setStatus(await res.json());
      setError("");
    } catch {
      setError("Cannot reach AI Firewall API on http://127.0.0.1:4001");
    }
  };

  useEffect(() => {
    fetchStatus();
  }, []);

  const postAction = async (endpoint, body = {}) => {
    setLoading(true);
    setError("");
    try {
      const res = await fetch(`${API}${endpoint}`, {
        method: "POST",
        headers: headers(),
        body: JSON.stringify(body)
      });
      if (!res.ok) setError(`Request to ${endpoint} rejected (check X-API-Key).`);
      await fetchStatus();
    } finally {
      setLoading(false);
    }
  };

  if (!status) return <div style={{ padding: 24, fontFamily: "system-ui" }}>{error || "Loading AI Firewall..."}</div>;

  return (
    <div style={{ padding: 24, fontFamily: "system-ui, sans-serif", maxWidth: 1200, margin: "0 auto" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
        <h2 style={{ margin: 0 }}>AI Firewall — Control Plane</h2>
        <span style={{
          padding: "4px 10px",
          borderRadius: 6,
          fontWeight: 700,
          background: status.enforcementMode === "ACTIVE" ? "#dcfce7" : "#fef3c7",
          color: status.enforcementMode === "ACTIVE" ? "#166534" : "#92400e"
        }}>
          MODE: {status.enforcementMode}
        </span>
      </div>

      {error && <div style={{ padding: 10, background: "#fee2e2", color: "#991b1b", borderRadius: 6, marginBottom: 16 }}>{error}</div>}

      {/* Controls Bar */}
      <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center", padding: 14, background: "#f4f6f8", borderRadius: 8, marginBottom: 16 }}>
        <label>
          <strong>API Key: </strong>
          <input type="password" placeholder="Optional in dev" value={apiKey} onChange={(e) => setApiKey(e.target.value)} style={{ width: 130 }} />
        </label>

        <label>
          <strong>AI Provider: </strong>
          <select value={status.activeProvider} onChange={(e) => postAction("/config", { activeProvider: e.target.value })}>
            {status.availableProviders.map((p) => <option key={p} value={p}>{p}</option>)}
          </select>
        </label>

        <label>
          <strong>Mode: </strong>
          <select value={status.enforcementMode} onChange={(e) => postAction("/config", { enforcementMode: e.target.value })}>
            <option value="SHADOW">SHADOW (Dry-Run)</option>
            <option value="ACTIVE">ACTIVE (Live ipset)</option>
          </select>
        </label>

        <label>
          <strong>Threshold: </strong>
          <input
            type="number" step="0.05" min="0.5" max="1.0"
            value={status.confidenceThreshold}
            onChange={(e) => postAction("/config", { confidenceThreshold: e.target.value })}
            style={{ width: 60 }}
          />
        </label>

        <div style={{ marginLeft: "auto", display: "flex", gap: 8 }}>
          <button disabled={loading} onClick={() => postAction("/telemetry", {
            src_ip: "203.0.113.45", layer: "L7_WAF", method: "POST", path: "/api/v1/login",
            status: 403, waf_rule_id: "942100", req_per_min: 64, payload_sample: "admin' UNION SELECT NULL,version()-- "
          })}>Simulate SQLi</button>

          <button disabled={loading} onClick={() => postAction("/telemetry", {
            src_ip: "198.51.100.77", layer: "L3_L4", method: "GET", path: "/", status: 429, req_per_min: 450
          })}>Simulate Tier-0 Burst</button>
        </div>
      </div>

      {/* Manual Block & Emergency Flush */}
      <div style={{ display: "flex", gap: 10, alignItems: "center", marginBottom: 20 }}>
        <input
          placeholder="Manual block IP (IPv4 or IPv6)"
          value={manualIp}
          onChange={(e) => setManualIp(e.target.value)}
          style={{ padding: 6, width: 240 }}
        />
        <button disabled={loading || !manualIp} onClick={() => { postAction("/bans/manual", { ip: manualIp }); setManualIp(""); }}>
          Block IP (1h)
        </button>
        <button
          disabled={loading}
          onClick={() => postAction("/bans/flush")}
          style={{ marginLeft: "auto", background: "#dc2626", color: "#fff", border: "none", padding: "6px 12px", borderRadius: 4, cursor: "pointer" }}
        >
          Emergency Flush All Bans
        </button>
      </div>

      {/* Active Firewall Bans */}
      <h3>Active Bans ({status.activeBans.length})</h3>
      <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14, marginBottom: 28 }}>
        <thead>
          <tr style={{ textAlign: "left", borderBottom: "2px solid #ddd" }}>
            <th style={{ padding: 8 }}>IP</th>
            <th style={{ padding: 8 }}>Family</th>
            <th style={{ padding: 8 }}>Reason</th>
            <th style={{ padding: 8 }}>Strikes</th>
            <th style={{ padding: 8 }}>Expires</th>
            <th style={{ padding: 8 }}>Action</th>
          </tr>
        </thead>
        <tbody>
          {status.activeBans.length === 0 ? (
            <tr><td colSpan={6} style={{ padding: 10, color: "#666" }}>No active bans.</td></tr>
          ) : status.activeBans.map((b) => (
            <tr key={b.ip} style={{ borderBottom: "1px solid #eee" }}>
              <td style={{ padding: 8 }}><code>{b.ip}</code></td>
              <td style={{ padding: 8 }}>{b.family}</td>
              <td style={{ padding: 8 }}>{b.reason}</td>
              <td style={{ padding: 8 }}>#{b.strikes}</td>
              <td style={{ padding: 8 }}>{new Date(b.expiresAt).toLocaleTimeString()}</td>
              <td style={{ padding: 8 }}>
                <button onClick={() => postAction("/bans/unban", { ip: b.ip })}>Unban</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      {/* Recent Telemetry Verdicts */}
      <h3>Recent Triage Verdicts</h3>
      <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
        <thead>
          <tr style={{ textAlign: "left", borderBottom: "2px solid #ddd" }}>
            <th style={{ padding: 8 }}>IP</th>
            <th style={{ padding: 8 }}>Provider</th>
            <th style={{ padding: 8 }}>Threat</th>
            <th style={{ padding: 8 }}>Conf.</th>
            <th style={{ padding: 8 }}>Firewall Result</th>
          </tr>
        </thead>
        <tbody>
          {status.recentVerdicts.map((v) => (
            <tr key={v.id} style={{ borderBottom: "1px solid #eee" }}>
              <td style={{ padding: 8 }}><code>{v.src_ip}</code></td>
              <td style={{ padding: 8 }}>{v.provider}</td>
              <td style={{ padding: 8 }}>{v.threat_type}</td>
              <td style={{ padding: 8 }}>{v.confidence}</td>
              <td style={{ padding: 8 }}><strong>{v.enforcement?.status}</strong> — {v.enforcement?.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
