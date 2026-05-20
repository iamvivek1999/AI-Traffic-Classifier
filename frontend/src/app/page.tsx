"use client";

import { useState, useEffect, useRef, useCallback } from "react";
import type {
  LiveRow,
  SSEEvent,
  BatchResponse,
  PerformanceResponse,
  StatusResponse,
} from "./api-types";

const API = "http://localhost:8000";

// ─── Helpers ────────────────────────────────────────────────────────────────

const BENIGN_LABELS = new Set(["benign", "normal", "unknown", "0"]);
const isMalicious = (label: string) =>
  !BENIGN_LABELS.has(label.trim().toLowerCase());

function actionBadge(action: string) {
  const a = action.toLowerCase();
  if (a.includes("blocked") && !a.includes("already") && !a.includes("dry"))
    return <span className="badge badge-blocked">🚫 blocked</span>;
  if (a.includes("dry_run"))
    return <span className="badge badge-dry-run">⚠️ dry-run</span>;
  if (a.includes("already"))
    return <span className="badge badge-already">🔁 already blocked</span>;
  if (a.includes("skipped"))
    return <span className="badge badge-skipped">↩ skipped</span>;
  if (a.includes("allowed"))
    return <span className="badge badge-allowed">✓ allowed</span>;
  return <span className="badge badge-default">{action}</span>;
}

function predCell(label: string) {
  if (isMalicious(label))
    return <span className="pred-malicious">{label}</span>;
  return <span className="pred-benign">{label}</span>;
}

function fmtBytes(b: string) {
  const n = Number(b);
  if (isNaN(n)) return b;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)} MB`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)} KB`;
  return `${n} B`;
}

function fmtConf(c: string) {
  const n = parseFloat(c);
  if (isNaN(n) || c === "") return "—";
  return `${(n * 100).toFixed(1)}%`;
}

function fmtDur(d: string) {
  const n = parseFloat(d);
  if (isNaN(n)) return d;
  return `${n.toFixed(0)} ms`;
}

// ─── CSS Bar Chart ───────────────────────────────────────────────────────────

function BarChart({
  data,
  colorClass = "cyan",
}: {
  data: Record<string, number>;
  colorClass?: string;
}) {
  const entries = Object.entries(data).sort((a, b) => b[1] - a[1]).slice(0, 10);
  const max = Math.max(...entries.map(([, v]) => v), 1);
  return (
    <div className="bar-chart">
      {entries.map(([label, count]) => (
        <div key={label} className="bar-row">
          <div className="bar-label" title={label}>{label}</div>
          <div className="bar-track">
            <div
              className={`bar-fill ${isMalicious(label) ? "crimson" : colorClass}`}
              style={{ width: `${(count / max) * 100}%` }}
            />
          </div>
          <div className="bar-count">{count}</div>
        </div>
      ))}
      {entries.length === 0 && (
        <p style={{ color: "var(--text-muted)", fontSize: 13, textAlign: "center", padding: "20px 0" }}>
          No data yet
        </p>
      )}
    </div>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
//  TAB 1 — Live Monitoring
// ═══════════════════════════════════════════════════════════════════════════════

function LiveMonitor() {
  const [rows, setRows] = useState<LiveRow[]>([]);
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const esRef = useRef<EventSource | null>(null);

  const connect = useCallback(() => {
    if (esRef.current) esRef.current.close();
    const es = new EventSource(`${API}/api/live/stream`);
    esRef.current = es;
    es.onopen = () => { setConnected(true); setError(null); };
    es.onmessage = (e) => {
      try {
        const msg: SSEEvent = JSON.parse(e.data);
        if (msg.type === "snapshot") setRows(msg.rows);
        else if (msg.type === "append") setRows((prev) => [...prev, ...msg.rows]);
        else if (msg.type === "error") setError(msg.message);
      } catch { /* ignore parse errors */ }
    };
    es.onerror = () => { setConnected(false); setError("Stream disconnected — retrying…"); };
  }, []);

  useEffect(() => {
    connect();
    return () => esRef.current?.close();
  }, [connect]);

  const total = rows.length;
  const maliciousRows = rows.filter((r) => isMalicious(r.prediction));
  const benign = total - maliciousRows.length;
  const blocked = rows.filter((r) =>
    r.action_taken.toLowerCase().includes("blocked") ||
    r.action_taken.toLowerCase().includes("dry_run")
  ).length;
  const lastSeen = rows.at(-1)?.timestamp ?? "—";

  // Distribution for charts
  const labelDist: Record<string, number> = {};
  const ipDist: Record<string, number> = {};
  rows.forEach((r) => {
    labelDist[r.prediction] = (labelDist[r.prediction] ?? 0) + 1;
    if (isMalicious(r.prediction))
      ipDist[r.src_ip] = (ipDist[r.src_ip] ?? 0) + 1;
  });

  const alertRows = rows.filter(
    (r) => isMalicious(r.prediction) || r.action_taken.toLowerCase() !== "allowed"
  ).slice(-20).reverse();

  return (
    <>
      <div className="page-header">
        <h1>
          <span className="live-dot" />
          Live Network Monitoring
        </h1>
        <p>
          Real-time stream from <code>logs/live_predictions.csv</code>
          &nbsp;·&nbsp;
          <span style={{ color: connected ? "#059669" : "#e11d48", fontWeight: 500 }}>
            {connected ? "● Connected" : "○ Disconnected"}
          </span>
        </p>
      </div>

      {error && <div className="alert alert-error">⚠ {error}</div>}

      <div className="metrics-grid">
        <div className="metric-card">
          <div className="metric-label">Total Flows</div>
          <div className="metric-value">{total}</div>
        </div>
        <div className="metric-card success">
          <div className="metric-label">Benign</div>
          <div className="metric-value">{benign}</div>
        </div>
        <div className="metric-card danger">
          <div className="metric-label">Malicious</div>
          <div className="metric-value">{maliciousRows.length}</div>
        </div>
        <div className="metric-card warning">
          <div className="metric-label">Blocked / Dry-run</div>
          <div className="metric-value">{blocked}</div>
        </div>
        <div className="metric-card info">
          <div className="metric-label">Last Seen</div>
          <div className="metric-value" style={{ fontSize: 14, paddingTop: 6 }}>{lastSeen.slice(11, 19) || "—"}</div>
          <div className="metric-sub">{lastSeen.slice(0, 10)}</div>
        </div>
      </div>

      {total === 0 ? (
        <div className="empty-state">
          <div className="empty-state-icon">📡</div>
          <h3>No live traffic yet</h3>
          <p>Start the capture engine to begin seeing predictions here.</p>
          <code>cd logic{"\n"}python live_capture.py</code>
        </div>
      ) : (
        <>
          {/* ── Alert table ── */}
          <div className="card" style={{ marginBottom: 24 }}>
            <div className="card-header">
              <div className="card-title">🚨 Malicious &amp; Blocked Flows</div>
              <span className="chip">{alertRows.length} alerts</span>
            </div>
            {alertRows.length === 0 ? (
              <div style={{ padding: "32px", textAlign: "center", color: "#059669", fontWeight: 500 }}>
                ✓ No malicious traffic detected
              </div>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Time</th><th>Src IP</th><th>Dst IP</th>
                      <th>Proto</th><th>Prediction</th><th>Confidence</th><th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {alertRows.map((r, i) => (
                      <tr key={i} className="row-malicious">
                        <td>{r.timestamp.slice(11, 19)}</td>
                        <td>{r.src_ip}</td>
                        <td>{r.dst_ip}</td>
                        <td>{r.protocol}</td>
                        <td>{predCell(r.prediction)}</td>
                        <td>{fmtConf(r.confidence)}</td>
                        <td>{actionBadge(r.action_taken)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* ── Charts ── */}
          <div className="charts-row">
            <div className="card">
              <div className="card-header"><div className="card-title">📊 Traffic Label Distribution</div></div>
              <div className="card-body"><BarChart data={labelDist} /></div>
            </div>
            <div className="card">
              <div className="card-header"><div className="card-title">🎯 Top Malicious Source IPs</div></div>
              <div className="card-body">
                {Object.keys(ipDist).length === 0
                  ? <p style={{ color: "#059669", textAlign: "center", padding: "20px 0", fontWeight: 500 }}>✓ No malicious IPs detected</p>
                  : <BarChart data={ipDist} colorClass="crimson" />}
              </div>
            </div>
          </div>

          {/* ── Full flow table ── */}
          <div className="card">
            <div className="card-header">
              <div className="card-title">📋 Latest 50 Flows</div>
              <span className="chip">{total} total</span>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Time</th><th>Src IP</th><th>Dst IP</th>
                    <th>Src Port</th><th>Dst Port</th><th>Proto</th>
                    <th>Packets</th><th>Bytes</th><th>Duration</th>
                    <th>Prediction</th><th>Conf</th><th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {[...rows].reverse().slice(0, 50).map((r, i) => (
                    <tr key={i} className={isMalicious(r.prediction) ? "row-malicious" : ""}>
                      <td>{r.timestamp.slice(11, 19)}</td>
                      <td>{r.src_ip}</td>
                      <td>{r.dst_ip}</td>
                      <td>{r.src_port}</td>
                      <td>{r.dst_port}</td>
                      <td>{r.protocol}</td>
                      <td>{r.packet_count}</td>
                      <td>{fmtBytes(r.total_bytes)}</td>
                      <td>{fmtDur(r.flow_duration_ms)}</td>
                      <td>{predCell(r.prediction)}</td>
                      <td>{fmtConf(r.confidence)}</td>
                      <td>{actionBadge(r.action_taken)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
//  TAB 2 — Batch Prediction
// ═══════════════════════════════════════════════════════════════════════════════

function BatchPredict() {
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<BatchResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  const handleFile = (f: File | null) => {
    setFile(f);
    setResult(null);
    setError(null);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragging(false);
    const f = e.dataTransfer.files[0];
    if (f) handleFile(f);
  };

  const submit = async () => {
    if (!file) return;
    setLoading(true);
    setError(null);
    setResult(null);
    const fd = new FormData();
    fd.append("file", file);
    try {
      const res = await fetch(`${API}/api/batch`, { method: "POST", body: fd });
      if (!res.ok) {
        const j = await res.json();
        throw new Error(j.detail ?? "Request failed");
      }
      setResult(await res.json());
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  const cols = result?.rows[0] ? Object.keys(result.rows[0]) : [];

  return (
    <>
      <div className="page-header">
        <h1>📂 Batch Prediction</h1>
        <p>Upload a .pcap, .pcapng, or .csv flow file to run offline inference.</p>
      </div>

      <div className="card" style={{ marginBottom: 24 }}>
        <div className="card-body">
          <div
            id="drop-zone"
            className={`drop-zone ${dragging ? "drag-over" : ""}`}
            onClick={() => inputRef.current?.click()}
            onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
            onDragLeave={() => setDragging(false)}
            onDrop={handleDrop}
          >
            <div className="drop-icon">{file ? "📄" : "☁️"}</div>
            <div className="drop-title">
              {file ? file.name : "Drop a file here or click to browse"}
            </div>
            <div className="drop-sub">
              {file
                ? `${(file.size / 1024).toFixed(1)} KB · ${file.name.split(".").pop()?.toUpperCase()}`
                : "Accepts .csv · .pcap · .pcapng"}
            </div>
            <input
              ref={inputRef}
              type="file"
              accept=".csv,.pcap,.pcapng"
              onChange={(e) => handleFile(e.target.files?.[0] ?? null)}
            />
          </div>

          {loading && (
            <div className="progress-bar" style={{ marginTop: 16 }}>
              <div className="progress-fill" style={{ width: "100%" }} />
            </div>
          )}

          <div style={{ display: "flex", gap: 12, marginTop: 16, justifyContent: "flex-end" }}>
            {file && (
              <button id="clear-btn" className="btn btn-ghost" onClick={() => handleFile(null)}>
                Clear
              </button>
            )}
            <button
              id="predict-btn"
              className="btn btn-primary"
              disabled={!file || loading}
              onClick={submit}
            >
              {loading ? <><span className="spinner" /> Running…</> : "▶ Run Prediction"}
            </button>
          </div>
        </div>
      </div>

      {error && <div className="alert alert-error">⚠ {error}</div>}

      {result && (
        <>
          <div className="alert alert-success">
            ✓ Prediction complete — {result.total} rows analysed from <strong>{result.filename}</strong>
          </div>

          <div className="charts-row" style={{ marginBottom: 24 }}>
            <div className="card">
              <div className="card-header"><div className="card-title">📊 Label Distribution</div></div>
              <div className="card-body"><BarChart data={result.distribution} /></div>
            </div>
            <div className="card">
              <div className="card-header"><div className="card-title">🔢 Summary</div></div>
              <div className="card-body">
                <div className="metrics-grid" style={{ gridTemplateColumns: "1fr 1fr" }}>
                  {Object.entries(result.distribution).map(([label, count]) => (
                    <div key={label} className={`metric-card ${isMalicious(label) ? "danger" : "success"}`}>
                      <div className="metric-label">{label}</div>
                      <div className="metric-value">{count}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>

          <div className="card">
            <div className="card-header">
              <div className="card-title">📋 Results (first 200 rows)</div>
              <span className="chip">{result.total} rows</span>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>{cols.map((c) => <th key={c}>{c}</th>)}</tr>
                </thead>
                <tbody>
                  {result.rows.map((row, i) => {
                    const pred = String(row["Prediction"] ?? row[cols.at(-1)!] ?? "");
                    return (
                      <tr key={i} className={isMalicious(pred) ? "row-malicious" : ""}>
                        {cols.map((c) => <td key={c}>{String(row[c] ?? "—")}</td>)}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
//  TAB 3 — Model Performance
// ═══════════════════════════════════════════════════════════════════════════════

const GRAPH_META: Array<{ key: keyof PerformanceResponse; label: string; icon: string }> = [
  { key: "confusion_matrix",   label: "Confusion Matrix",   icon: "🔲" },
  { key: "feature_importance", label: "Feature Importance", icon: "🔑" },
  { key: "model_comparison",   label: "Model Comparison",   icon: "⚡" },
  { key: "roc_curve",          label: "ROC Curve",          icon: "📈" },
  { key: "correlation_matrix", label: "Correlation Matrix", icon: "🔗" },
];

function ModelPerformance() {
  const [data, setData] = useState<PerformanceResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetch(`${API}/api/performance`)
      .then((r) => { if (!r.ok) throw new Error("Failed to fetch"); return r.json(); })
      .then((d) => setData(d))
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  const available = data ? GRAPH_META.filter((g) => data[g.key] !== null) : [];

  return (
    <>
      <div className="page-header">
        <h1>📊 Model Performance</h1>
        <p>Visual evaluation of the trained classifier. Run <code style={{ fontFamily: "var(--font-mono)", color: "var(--cyan)", fontSize: 12 }}>python main.py --train</code> to generate graphs.</p>
      </div>

      {loading && (
        <div className="empty-state">
          <span className="spinner" style={{ width: 32, height: 32, borderWidth: 3 }} />
          <p>Loading graphs…</p>
        </div>
      )}

      {error && <div className="alert alert-error">⚠ {error}</div>}

      {data && available.length === 0 && (
        <div className="empty-state">
          <div className="empty-state-icon">🔬</div>
          <h3>No graphs yet</h3>
          <p>Train the model to generate evaluation plots.</p>
          <code style={{ display: "block", marginTop: 12, padding: "10px 16px", background: "var(--bg-surface)", border: "1px solid var(--border)", borderRadius: "var(--radius)", fontFamily: "var(--font-mono)", fontSize: 12.5, color: "var(--indigo)", textAlign: "left" }}>cd logic{"\n"}python main.py --train dataset/your_data.csv</code>
        </div>
      )}

      {data && available.length > 0 && (
        <div className="graph-grid">
          {GRAPH_META.map((g) => (
            <div key={g.key} className="graph-card">
              <div className="graph-card-header">{g.icon} {g.label}</div>
              {data[g.key] ? (
                <img src={data[g.key]!} alt={g.label} />
              ) : (
                <div className="graph-empty">
                  <div className="graph-empty-icon">📉</div>
                  <p>Not generated yet</p>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </>
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
//  Root App
// ═══════════════════════════════════════════════════════════════════════════════

const TABS = [
  { id: "live",    label: "Live Monitoring",   icon: "🔴" },
  { id: "batch",   label: "Batch Prediction",  icon: "📂" },
  { id: "perf",    label: "Model Performance", icon: "📊" },
] as const;
type TabId = (typeof TABS)[number]["id"];

export default function Home() {
  const [tab, setTab] = useState<TabId>("live");
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);

  useEffect(() => {
    fetch(`${API}/api/status`)
      .then((r) => r.ok && setApiOnline(true))
      .catch(() => setApiOnline(false));
  }, []);

  return (
    <div className="app-shell">
      {/* ── Topbar ── */}
      <header className="topbar">
        <div className="topbar-brand">
          <div className="shield-icon">🛡️</div>
          AI Traffic Classifier
        </div>
        <div className="status-pill">
          <div className={`status-dot ${apiOnline === true ? "online" : apiOnline === false ? "offline" : ""}`} />
          {apiOnline === true ? "API online · port 8000" : apiOnline === false ? "API offline — run api_server.py" : "Connecting…"}
        </div>
      </header>

      {/* ── Tab bar ── */}
      <nav className="tab-bar">
        {TABS.map((t) => (
          <button
            key={t.id}
            id={`tab-${t.id}`}
            className={`tab-btn ${tab === t.id ? "active" : ""}`}
            onClick={() => setTab(t.id)}
          >
            <span className="tab-icon">{t.icon}</span>
            {t.label}
          </button>
        ))}
      </nav>

      {/* ── Page content ── */}
      <main className="page-content">
        {apiOnline === false && (
          <div className="alert alert-error" style={{ marginBottom: 24 }}>
            ⚠ Cannot reach API at <strong>{API}</strong> —{" "}
            <code>cd logic &amp;&amp; python -m uvicorn api_server:app --reload --port 8000</code>
          </div>
        )}
        {tab === "live"  && <LiveMonitor />}
        {tab === "batch" && <BatchPredict />}
        {tab === "perf"  && <ModelPerformance />}
      </main>
    </div>
  );
}
