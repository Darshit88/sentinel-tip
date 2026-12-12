import { useState, useEffect } from 'react';
import axios from 'axios';
import {
  ShieldAlert,
  Search,
  Activity,
  Clock,
  CheckCircle,
  Terminal,
  Database,
  Laptop,
  Upload,
  Download,
  Sparkles,
} from 'lucide-react';

const API = 'http://localhost:5000/api';

export default function App() {
  const [metrics, setMetrics] = useState({ totalIocs: 0, openAlerts: 0, avgMttd: 0, avgMttr: 0 });
  const [rawLogs, setRawLogs] = useState('');
  const [correlationResult, setCorrelationResult] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [iocs, setIocs] = useState([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [activeTab, setActiveTab] = useState('correlate');
  const [loadingHostScan, setLoadingHostScan] = useState(false);
  const [vtResult, setVtResult] = useState(null);

  const fetchAll = async () => {
    const [mRes, aRes, iRes] = await Promise.all([
      axios.get(`${API}/metrics`),
      axios.get(`${API}/alerts`),
      axios.get(`${API}/iocs`),
    ]);
    setMetrics(mRes.data);
    setAlerts(aRes.data);
    setIocs(iRes.data);
  };

  useEffect(() => {
    fetchAll();
  }, []);

  const handleCorrelate = async () => {
    if (!rawLogs.trim()) return;
    const res = await axios.post(`${API}/correlate`, { rawLogs });
    setCorrelationResult(res.data);
    setVtResult(null);
    fetchAll();
  };

  const handleLoadDbSample = async () => {
    const res = await axios.get(`${API}/sample-logs`);
    setRawLogs(res.data.sampleLogs);
  };

  const handleScanLaptopLive = async () => {
    setLoadingHostScan(true);
    try {
      const res = await axios.get(`${API}/scan-host`);
      setRawLogs(res.data.rawLogs || 'No active connections captured.');
      setCorrelationResult({
        extractedCount: res.data.extractedCount,
        matches: res.data.matches,
      });
      fetchAll();
    } catch (err) {
      alert('Host scan failed. Ensure backend is running.');
    } finally {
      setLoadingHostScan(false);
    }
  };

  const handleFileUpload = (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (event) => setRawLogs(event.target.result);
    reader.readAsText(file);
  };

  const handleVirusTotalEnrich = async (indicator) => {
    try {
      const res = await axios.get(`${API}/enrich/${encodeURIComponent(indicator)}`);
      setVtResult(res.data);
    } catch (err) {
      alert(err.response?.data?.error || 'VirusTotal lookup failed (check VT_API_KEY in backend/.env)');
    }
  };

  const handleSearchIocs = async (e) => {
    e.preventDefault();
    const res = await axios.get(`${API}/iocs?q=${encodeURIComponent(searchQuery)}`);
    setIocs(res.data);
  };

  const handleUpdateAlert = async (id, status, analyst_notes) => {
    await axios.patch(`${API}/alerts/${id}`, { status, analyst_notes });
    fetchAll();
  };

  return (
    <div className="min-h-screen p-6 max-w-7xl mx-auto space-y-6">
      {/* Header */}
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center gap-3">
          <ShieldAlert className="w-8 h-8 text-cyan-400" />
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-white">SentinelTIP</h1>
            <p className="text-xs text-slate-400">Threat Intelligence Platform & IOC Log Correlation Workbench</p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            onClick={handleScanLaptopLive}
            disabled={loadingHostScan}
            className="flex items-center gap-2 bg-emerald-600/20 hover:bg-emerald-600/30 text-emerald-300 border border-emerald-500/40 px-3.5 py-1.5 rounded-lg text-xs font-semibold transition cursor-pointer"
          >
            <Laptop className="w-4 h-4" />
            {loadingHostScan ? 'Scanning Host...' : 'Scan My Laptop Live'}
          </button>

          <a
            href={`${API}/export/stix`}
            className="flex items-center gap-2 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 px-3.5 py-1.5 rounded-lg text-xs font-semibold transition"
          >
            <Download className="w-4 h-4 text-cyan-400" /> Export STIX 2.1
          </a>

          <div className="flex gap-1 bg-slate-900 p-1 rounded-lg border border-slate-800">
            {['correlate', 'alerts', 'intel'].map((tab) => (
              <button
                key={tab}
                onClick={() => setActiveTab(tab)}
                className={`px-3.5 py-1.5 rounded-md text-xs font-medium capitalize transition cursor-pointer ${
                  activeTab === tab
                    ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {tab === 'correlate'
                  ? 'Log Correlator'
                  : tab === 'alerts'
                  ? `Alert Queue (${metrics.openAlerts})`
                  : 'IOC Database'}
              </button>
            ))}
          </div>
        </div>
      </header>

      {/* SOC Operational Metrics (KPIs) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard icon={<Database className="text-cyan-400" />} label="Active Threat IOCs" value={metrics.totalIocs} />
        <MetricCard icon={<Activity className="text-rose-400" />} label="Open Triage Alerts" value={metrics.openAlerts} />
        <MetricCard icon={<Clock className="text-amber-400" />} label="Mean Time to Detect (MTTD)" value={`${metrics.avgMttd} min`} />
        <MetricCard icon={<CheckCircle className="text-emerald-400" />} label="Mean Time to Respond (MTTR)" value={`${metrics.avgMttr} min`} />
      </div>

      {/* Tab 1: Raw Log IOC Correlation Engine */}
      {activeTab === 'correlate' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-semibold text-white flex items-center gap-2 text-sm">
                <Terminal className="w-4 h-4 text-cyan-400" /> Paste or Upload Telemetry Logs
              </h2>
              <div className="flex items-center gap-2">
                <label className="flex items-center gap-1.5 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 px-3 py-1 rounded border border-slate-700 cursor-pointer">
                  <Upload className="w-3.5 h-3.5 text-cyan-400" /> Upload .log/.csv
                  <input type="file" accept=".log,.txt,.csv,.json" onChange={handleFileUpload} className="hidden" />
                </label>
                <button
                  onClick={handleLoadDbSample}
                  className="flex items-center gap-1.5 text-xs bg-slate-800 hover:bg-slate-700 text-cyan-300 px-3 py-1 rounded border border-slate-700 cursor-pointer"
                >
                  <Sparkles className="w-3.5 h-3.5" /> Load Live DB Sample
                </button>
              </div>
            </div>

            <textarea
              rows={11}
              value={rawLogs}
              onChange={(e) => setRawLogs(e.target.value)}
              placeholder="Paste syslog, firewall CSV, proxy logs, Sysmon events, or click 'Scan My Laptop Live'..."
              className="w-full bg-slate-950 border border-slate-800 rounded-lg p-3 font-mono text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
            />
            <button
              onClick={handleCorrelate}
              className="w-full bg-cyan-600 hover:bg-cyan-500 text-white font-medium py-2.5 rounded-lg transition cursor-pointer"
            >
              Extract Artifacts & Correlate Against Threat Intel
            </button>
          </div>

          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 space-y-4">
            <h2 className="font-semibold text-white text-sm">Correlation Findings</h2>
            {!correlationResult ? (
              <p className="text-sm text-slate-500">
                Run a log scan or click <strong>Scan My Laptop Live</strong> to extract IPs, URLs, domains, and SHA-256/MD5 hashes and cross-reference them against known malicious infrastructure.
              </p>
            ) : (
              <div className="space-y-3">
                <div className="text-xs text-slate-400 bg-slate-950 p-3 rounded border border-slate-800">
                  Extracted <span className="text-white font-bold">{correlationResult.extractedCount}</span> unique observables • Found{' '}
                  <span className="text-rose-400 font-bold">{correlationResult.matches.length}</span> confirmed Threat Intel hits
                </div>

                {vtResult && (
                  <div className="p-3 rounded-lg bg-cyan-950/30 border border-cyan-500/40 text-xs space-y-1">
                    <div className="font-bold text-cyan-300">VirusTotal Reputation: {vtResult.indicator}</div>
                    <div className="text-slate-300">
                      Malicious: <span className="text-rose-400 font-bold">{vtResult.malicious}</span> • Suspicious:{' '}
                      <span className="text-amber-400 font-bold">{vtResult.suspicious}</span> • Harmless:{' '}
                      <span className="text-emerald-400 font-bold">{vtResult.harmless}</span>
                    </div>
                  </div>
                )}

                {correlationResult.matches.map((m) => (
                  <div key={m.id} className="p-3.5 rounded-lg bg-rose-950/20 border border-rose-500/40 space-y-2">
                    <div className="flex justify-between items-start gap-2">
                      <span className="font-mono text-sm font-bold text-rose-300 break-all">{m.indicator}</span>
                      <span className="shrink-0 text-xs px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 font-semibold">
                        Confidence: {m.confidence_score}%
                      </span>
                    </div>
                    <p className="text-xs text-slate-300">
                      <span className="text-slate-400">Malware:</span> {m.malware_family} ({m.threat_type})
                    </p>
                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                      <p className="text-xs text-cyan-300">{m.mitre_tactic} • {m.source}</p>
                      <button
                        onClick={() => handleVirusTotalEnrich(m.indicator)}
                        className="text-xs bg-slate-800 hover:bg-slate-700 text-cyan-300 px-2.5 py-1 rounded border border-slate-700 cursor-pointer"
                      >
                        Verify on VirusTotal
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tab 2: SOC Incident Triage Queue */}
      {activeTab === 'alerts' && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl overflow-hidden">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-950 text-slate-400 text-xs uppercase border-b border-slate-800">
              <tr>
                <th className="p-4">Severity</th>
                <th className="p-4">Alert & Indicator</th>
                <th className="p-4">MITRE ATT&CK</th>
                <th className="p-4">Status</th>
                <th className="p-4">Triage Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {alerts.map((alert) => (
                <tr key={alert.id} className="hover:bg-slate-800/40">
                  <td className="p-4">
                    <span
                      className={`px-2.5 py-1 rounded text-xs font-bold ${
                        alert.severity === 'Critical' ? 'bg-rose-500/20 text-rose-300' : 'bg-amber-500/20 text-amber-300'
                      }`}
                    >
                      {alert.severity}
                    </span>
                  </td>
                  <td className="p-4">
                    <div className="font-medium text-white">{alert.title}</div>
                    <div className="font-mono text-xs text-cyan-400 break-all">{alert.matched_indicator}</div>
                  </td>
                  <td className="p-4 text-xs text-slate-300">{alert.mitre_technique}</td>
                  <td className="p-4 text-xs font-semibold text-slate-200">{alert.status}</td>
                  <td className="p-4 flex gap-2">
                    <button
                      onClick={() => handleUpdateAlert(alert.id, 'Investigating', 'Analyst acknowledged and reviewing telemetry.')}
                      className="px-2.5 py-1 text-xs bg-amber-600/30 hover:bg-amber-600/50 text-amber-200 rounded cursor-pointer"
                    >
                      Acknowledge
                    </button>
                    <button
                      onClick={() => handleUpdateAlert(alert.id, 'Contained', 'Host isolated and indicator blocked at firewall.')}
                      className="px-2.5 py-1 text-xs bg-emerald-600/30 hover:bg-emerald-600/50 text-emerald-200 rounded cursor-pointer"
                    >
                      Contain & Close
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Tab 3: Threat Intelligence IOC Database */}
      {activeTab === 'intel' && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 space-y-4">
          <form onSubmit={handleSearchIocs} className="flex gap-2">
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search IP, domain, SHA-256 hash, or malware family (e.g., Cobalt Strike)..."
              className="flex-1 bg-slate-950 border border-slate-800 rounded-lg px-4 py-2 text-sm text-white focus:outline-none focus:border-cyan-500"
            />
            <button
              type="submit"
              className="bg-cyan-600 hover:bg-cyan-500 px-4 py-2 rounded-lg text-sm font-medium flex items-center gap-2 cursor-pointer"
            >
              <Search className="w-4 h-4" /> Lookup
            </button>
          </form>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-950 text-slate-400 text-xs uppercase border-b border-slate-800">
                <tr>
                  <th className="p-3">Indicator</th>
                  <th className="p-3">Type</th>
                  <th className="p-3">Malware Family</th>
                  <th className="p-3">Confidence</th>
                  <th className="p-3">Feed Source</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {iocs.map((ioc) => (
                  <tr key={ioc.id}>
                    <td className="p-3 font-mono text-xs text-cyan-300 break-all">{ioc.indicator}</td>
                    <td className="p-3 uppercase text-xs text-slate-400">{ioc.ioc_type}</td>
                    <td className="p-3 text-white font-medium">{ioc.malware_family}</td>
                    <td className="p-3 text-xs text-rose-400 font-bold">{ioc.confidence_score}%</td>
                    <td className="p-3 text-xs text-slate-400">{ioc.source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

function MetricCard({ icon, label, value }) {
  return (
    <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 flex items-center gap-4">
      <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">{icon}</div>
      <div>
        <p className="text-xs text-slate-400">{label}</p>
        <p className="text-xl font-bold text-white">{value}</p>
      </div>
    </div>
  );
}