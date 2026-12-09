import React, { useState, useEffect } from 'react';
import axios from 'axios';
import {
  Shield, ShieldAlert, Cpu, Cloud, FileText, Lock, Activity,
  Upload, CheckCircle2, AlertTriangle, Zap, Download, Printer,
  LogOut, Terminal, Sparkles, Eye
} from 'lucide-react';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, CartesianGrid, Legend
} from 'recharts';

const API = 'http://127.0.0.1:8000/api';

const SEVERITY_COLORS = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#10b981',
};

export default function App() {
  const [user, setUser] = useState(() => {
    const saved = localStorage.getItem('sentinel_user');
    return saved ? JSON.parse(saved) : null;
  });
  const [authMode, setAuthMode] = useState('login');
  const [authForm, setAuthForm] = useState({ full_name: '', email: '', password: '', role: 'Admin' });
  const [authError, setAuthError] = useState('');

  const [activeTab, setActiveTab] = useState('dashboard');
  const [stats, setStats] = useState(null);
  const [history, setHistory] = useState([]);
  const [selectedScan, setSelectedScan] = useState(null);

  // Single Scan States
  const [singleFile, setSingleFile] = useState(null);
  const [scanningSingle, setScanningSingle] = useState(false);

  // PDC Lab States
  const [pdcFiles, setPdcFiles] = useState([]);
  const [workers, setWorkers] = useState(4);
  const [executorType, setExecutorType] = useState('thread');
  const [synthCount, setSynthCount] = useState(12);
  const [runningPdc, setRunningPdc] = useState(false);
  const [pdcResult, setPdcResult] = useState(null);

  const fetchAllData = async () => {
    try {
      const [statsRes, histRes] = await Promise.all([
        axios.get(`${API}/dashboard/stats`),
        axios.get(`${API}/history`),
      ]);
      setStats(statsRes.data);
      setHistory(histRes.data);
      if (!selectedScan && histRes.data.length > 0) {
        setSelectedScan(histRes.data[0]);
      }
    } catch (err) {
      console.error('Backend fetch error:', err);
    }
  };

  useEffect(() => {
    if (user) {
      fetchAllData();
    }
  }, [user]);

  const handleAuth = async (e) => {
    e.preventDefault();
    setAuthError('');
    try {
      const endpoint = authMode === 'login' ? '/auth/login' : '/auth/register';
      const res = await axios.post(`${API}${endpoint}`, authForm);
      localStorage.setItem('sentinel_user', JSON.stringify(res.data.user));
      setUser(res.data.user);
    } catch (err) {
      setAuthError(err.response?.data?.detail || 'Authentication failed. Check backend server.');
    }
  };

  const handleLogout = () => {
    localStorage.removeItem('sentinel_user');
    setUser(null);
  };

  const handleSingleScan = async (e) => {
    e.preventDefault();
    if (!singleFile) return;
    setScanningSingle(true);
    try {
      const formData = new FormData();
      formData.append('file', singleFile);
      const res = await axios.post(`${API}/scan/single`, formData);
      setSelectedScan(res.data);
      await fetchAllData();
      setActiveTab('inspector');
    } catch (err) {
      alert(err.response?.data?.detail || 'Scan failed');
    } finally {
      setScanningSingle(false);
    }
  };

  const handlePdcBatch = async (e) => {
    e.preventDefault();
    if (!pdcFiles.length) return;
    setRunningPdc(true);
    try {
      const formData = new FormData();
      for (let i = 0; i < pdcFiles.length; i++) {
        formData.append('files', pdcFiles[i]);
      }
      formData.append('workers', workers);
      formData.append('executor_type', executorType);
      const res = await axios.post(`${API}/scan/pdc-batch`, formData);
      setPdcResult(res.data);
      await fetchAllData();
    } catch (err) {
      alert('PDC Batch execution failed');
    } finally {
      setRunningPdc(false);
    }
  };

  const handleSyntheticExperiment = async () => {
    setRunningPdc(true);
    try {
      const res = await axios.post(
        `${API}/pdc/synthetic-experiment?doc_count=${synthCount}&workers=${workers}&executor_type=${executorType}`
      );
      setPdcResult(res.data);
    } catch (err) {
      alert('Synthetic benchmark failed');
    } finally {
      setRunningPdc(false);
    }
  };

  // ==================== AUTH SCREEN ====================
  if (!user) {
    return (
      <div className="min-h-screen bg-[#05060b] cyber-grid flex items-center justify-center p-4 relative overflow-hidden">
        <div className="absolute -top-32 -left-32 w-96 h-96 bg-purple-600/20 rounded-full blur-3xl" />
        <div className="absolute -bottom-32 -right-32 w-96 h-96 bg-blue-600/20 rounded-full blur-3xl" />

        <div className="w-full max-w-md bg-[#0b0e1a]/90 backdrop-blur-xl border border-purple-500/30 rounded-2xl p-8 shadow-[0_0_50px_rgba(147,51,234,0.2)] relative z-10">
          <div className="flex items-center gap-3 mb-6">
            <div className="p-3 rounded-xl bg-gradient-to-br from-purple-600 to-blue-600 shadow-lg shadow-purple-500/30">
              <Shield className="w-7 h-7 text-white" />
            </div>
            <div>
              <h1 className="text-2xl font-bold tracking-wider bg-gradient-to-r from-purple-400 via-blue-400 to-cyan-300 bg-clip-text text-transparent">
                SENTINEL AI
              </h1>
              <p className="text-xs text-slate-400">Zero-Trust Cloud & PDC Security Command</p>
            </div>
          </div>

          <div className="flex bg-[#121629] p-1 rounded-xl mb-6 border border-slate-800">
            <button
              type="button"
              onClick={() => setAuthMode('login')}
              className={`flex-1 py-2 text-sm font-medium rounded-lg transition ${
                authMode === 'login'
                  ? 'bg-gradient-to-r from-purple-600 to-blue-600 text-white shadow'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => setAuthMode('register')}
              className={`flex-1 py-2 text-sm font-medium rounded-lg transition ${
                authMode === 'register'
                  ? 'bg-gradient-to-r from-purple-600 to-blue-600 text-white shadow'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Create Account
            </button>
          </div>

          {authError && (
            <div className="mb-4 p-3 rounded-lg bg-red-500/10 border border-red-500/40 text-red-300 text-xs">
              {authError}
            </div>
          )}

          <form onSubmit={handleAuth} className="space-y-4">
            {authMode === 'register' && (
              <div>
                <label className="block text-xs text-slate-400 mb-1">Full Name</label>
                <input
                  type="text"
                  required
                  placeholder="Novera"
                  value={authForm.full_name}
                  onChange={(e) => setAuthForm({ ...authForm, full_name: e.target.value })}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-[#111526] border border-slate-700/80 text-sm focus:outline-none focus:border-purple-500"
                />
              </div>
            )}
            <div>
              <label className="block text-xs text-slate-400 mb-1">Security Email</label>
              <input
                type="email"
                required
                placeholder="analyst@sentinel.ai"
                value={authForm.email}
                onChange={(e) => setAuthForm({ ...authForm, email: e.target.value })}
                className="w-full px-3.5 py-2.5 rounded-xl bg-[#111526] border border-slate-700/80 text-sm focus:outline-none focus:border-purple-500"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Password</label>
              <input
                type="password"
                required
                placeholder="••••••••"
                value={authForm.password}
                onChange={(e) => setAuthForm({ ...authForm, password: e.target.value })}
                className="w-full px-3.5 py-2.5 rounded-xl bg-[#111526] border border-slate-700/80 text-sm focus:outline-none focus:border-purple-500"
              />
            </div>
            {authMode === 'register' && (
              <div>
                <label className="block text-xs text-slate-400 mb-1">RBAC Clearance Role</label>
                <select
                  value={authForm.role}
                  onChange={(e) => setAuthForm({ ...authForm, role: e.target.value })}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-[#111526] border border-slate-700/80 text-sm focus:outline-none focus:border-purple-500"
                >
                  <option value="Admin">Admin (Full Cloud & Decrypt Access)</option>
                  <option value="Analyst">Analyst (Scan & Redact Access)</option>
                  <option value="Viewer">Viewer (Read-Only Audit Access)</option>
                </select>
              </div>
            )}

            <button
              type="submit"
              className="w-full py-3 rounded-xl bg-gradient-to-r from-purple-600 via-indigo-600 to-blue-600 hover:from-purple-500 hover:to-blue-500 text-white font-semibold text-sm shadow-lg shadow-purple-600/30 transition cursor-pointer"
            >
              {authMode === 'login' ? 'Initialize Session' : 'Register & Enter Command Center'}
            </button>
          </form>

          <button
            type="button"
            onClick={() => setUser({ full_name: 'Novera (Demo)', email: 'novera@sentinel.ai', role: 'Admin' })}
            className="w-full mt-3 py-2 text-xs text-blue-400 hover:text-blue-300 transition cursor-pointer"
          >
            Quick Demo Bypass →
          </button>
        </div>
      </div>
    );
  }

  const severityPieData = stats
    ? [
        { name: 'Critical', value: stats.critical_count },
        { name: 'High', value: stats.high_count },
        { name: 'Medium', value: stats.medium_count },
        { name: 'Low', value: stats.low_count },
      ].filter((d) => d.value > 0)
    : [];

  // ==================== MAIN COMMAND CENTER ====================
  return (
    <div className="min-h-screen bg-[#05060b] cyber-grid text-slate-200 flex">
      {/* LEFT CYBER SIDEBAR */}
      <aside className="w-64 bg-[#090c17]/95 border-r border-purple-500/20 flex flex-col justify-between p-5 no-print">
        <div>
          <div className="flex items-center gap-3 pb-6 border-b border-slate-800/80">
            <div className="p-2.5 rounded-xl bg-gradient-to-br from-purple-600 to-blue-500 shadow-lg shadow-purple-600/30">
              <Shield className="w-6 h-6 text-white" />
            </div>
            <div>
              <h1 className="font-bold text-lg tracking-wider bg-gradient-to-r from-purple-400 to-cyan-300 bg-clip-text text-transparent">
                SENTINEL AI
              </h1>
              <span className="text-[10px] uppercase tracking-widest text-blue-400 font-semibold">
                SOC & PDC Engine v1.0
              </span>
            </div>
          </div>

          <nav className="mt-6 space-y-1.5">
            {[
              { id: 'dashboard', label: 'Command Overview', icon: Activity },
              { id: 'scanner', label: 'AI Threat Scanner', icon: Upload },
              { id: 'inspector', label: 'X-Ray Redaction & Risk', icon: Eye },
              { id: 'pdc', label: 'PDC Parallel Lab', icon: Cpu, badge: 'PDC' },
              { id: 'vault', label: 'Cloud Vault & History', icon: Cloud },
              { id: 'report', label: 'Audit & PDF Report', icon: FileText },
            ].map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setActiveTab(item.id)}
                  className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-sm font-medium transition cursor-pointer ${
                    active
                      ? 'bg-gradient-to-r from-purple-600/30 to-blue-600/20 text-white border border-purple-500/40 shadow-[0_0_20px_rgba(147,51,234,0.15)]'
                      : 'text-slate-400 hover:text-white hover:bg-slate-800/40'
                  }`}
                >
                  <span className="flex items-center gap-3">
                    <Icon className={`w-4 h-4 ${active ? 'text-purple-400' : 'text-slate-400'}`} />
                    {item.label}
                  </span>
                  {item.badge && (
                    <span className="text-[10px] px-1.5 py-0.5 rounded bg-blue-500/20 text-blue-300 border border-blue-500/30">
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="pt-4 border-t border-slate-800/80">
          <div className="p-3 rounded-xl bg-[#101426] border border-slate-800 mb-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-white">{user.full_name}</span>
              <span className="text-[10px] px-2 py-0.5 rounded-full bg-purple-500/20 text-purple-300 border border-purple-500/30">
                {user.role}
              </span>
            </div>
            <p className="text-[11px] text-slate-400 truncate mt-0.5">{user.email}</p>
          </div>
          <button
            onClick={handleLogout}
            className="w-full flex items-center justify-center gap-2 py-2 rounded-xl text-xs text-slate-400 hover:text-red-400 hover:bg-red-500/10 transition cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" /> Terminate Session
          </button>
        </div>
      </aside>

      {/* MAIN CONTENT AREA */}
      <main className="flex-1 p-6 lg:p-8 overflow-y-auto">
        {/* TOP HEADER BAR */}
        <header className="flex flex-wrap items-center justify-between gap-4 mb-8 no-print">
          <div>
            <h2 className="text-2xl font-bold text-white flex items-center gap-2">
              {activeTab === 'dashboard' && 'Security Operations & Risk Telemetry'}
              {activeTab === 'scanner' && 'AI Sensitive Data Ingestion'}
              {activeTab === 'inspector' && 'Explainable AI & Redaction Inspector'}
              {activeTab === 'pdc' && 'Parallel & Distributed Computing (PDC) Lab'}
              {activeTab === 'vault' && 'Encrypted Cloud Storage & Scan Archive'}
              {activeTab === 'report' && 'Executive Security Compliance Report'}
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              AES-256-GCM Encryption • SHA-256 Integrity • Concurrent Worker Pipeline Active
            </p>
          </div>

          <div className="flex items-center gap-3">
            <div className="flex items-center gap-2 px-3 py-1.5 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
              FastAPI & PDC Engine Online
            </div>
            <button
              onClick={() => setActiveTab('scanner')}
              className="px-4 py-2 rounded-xl bg-gradient-to-r from-purple-600 to-blue-600 hover:from-purple-500 hover:to-blue-500 text-white text-xs font-semibold flex items-center gap-2 shadow-lg shadow-purple-600/25 cursor-pointer"
            >
              <Sparkles className="w-3.5 h-3.5" /> New Scan
            </button>
          </div>
        </header>

        {/* ==================== TAB 1: DASHBOARD ==================== */}
        {activeTab === 'dashboard' && (
          <div className="space-y-6">
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
              {[
                {
                  title: 'Total Scanned Docs',
                  value: stats?.total_scanned ?? 0,
                  sub: 'SHA-256 Verified & Indexed',
                  icon: FileText,
                  accent: 'from-blue-500 to-cyan-400',
                },
                {
                  title: 'Critical Risk Alerts',
                  value: stats?.critical_count ?? 0,
                  sub: 'Immediate Redaction Required',
                  icon: ShieldAlert,
                  accent: 'from-red-500 to-pink-500',
                },
                {
                  title: 'High Risk Documents',
                  value: stats?.high_count ?? 0,
                  sub: 'Restricted Cloud Policy',
                  icon: AlertTriangle,
                  accent: 'from-orange-500 to-amber-400',
                },
                {
                  title: 'Avg Threat Score',
                  value: `${stats?.average_risk_score ?? 0}/100`,
                  sub: 'Weighted AI Risk Index',
                  icon: Lock,
                  accent: 'from-purple-500 to-indigo-500',
                },
              ].map((card, idx) => {
                const Icon = card.icon;
                return (
                  <div
                    key={idx}
                    className="bg-[#0b0f1d]/90 border border-slate-800/90 hover:border-purple-500/40 rounded-2xl p-5 transition shadow-lg"
                  >
                    <div className="flex items-center justify-between mb-3">
                      <span className="text-xs text-slate-400 font-medium">{card.title}</span>
                      <div className={`p-2 rounded-lg bg-gradient-to-br ${card.accent} bg-opacity-20`}>
                        <Icon className="w-4 h-4 text-white" />
                      </div>
                    </div>
                    <div className="text-3xl font-bold text-white">{card.value}</div>
                    <p className="text-[11px] text-slate-500 mt-1">{card.sub}</p>
                  </div>
                );
              })}
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-2 bg-[#0b0f1d]/90 border border-slate-800/90 rounded-2xl p-5">
                <h3 className="text-sm font-semibold text-white mb-4">Detected Sensitive Data Categories</h3>
                <div className="h-64">
                  {stats?.category_distribution?.length > 0 ? (
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={stats.category_distribution}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                        <YAxis stroke="#94a3b8" fontSize={11} />
                        <Tooltip
                          contentStyle={{ backgroundColor: '#0f172a', borderColor: '#6366f1', borderRadius: '10px' }}
                        />
                        <Bar dataKey="value" fill="#8b5cf6" radius={[6, 6, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  ) : (
                    <div className="h-full flex flex-col items-center justify-center text-slate-500 text-xs">
                      <p>No scan telemetry yet. Upload a document or run a PDC experiment!</p>
                    </div>
                  )}
                </div>
              </div>

              <div className="bg-[#0b0f1d]/90 border border-slate-800/90 rounded-2xl p-5">
                <h3 className="text-sm font-semibold text-white mb-4">Severity Distribution</h3>
                <div className="h-64">
                  {severityPieData.length > 0 ? (
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie data={severityPieData} dataKey="value" nameKey="name" innerRadius={50} outerRadius={80} paddingAngle={4}>
                          {severityPieData.map((entry) => (
                            <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] || '#3b82f6'} />
                          ))}
                        </Pie>
                        <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#6366f1' }} />
                        <Legend />
                      </PieChart>
                    </ResponsiveContainer>
                  ) : (
                    <div className="h-full flex items-center justify-center text-slate-500 text-xs">
                      Awaiting first document scan
                    </div>
                  )}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-2 bg-[#0b0f1d]/90 border border-slate-800/90 rounded-2xl p-5">
                <div className="flex items-center justify-between mb-4">
                  <h3 className="text-sm font-semibold text-white">Recent Security Scans</h3>
                  <button
                    onClick={() => setActiveTab('vault')}
                    className="text-xs text-blue-400 hover:underline cursor-pointer"
                  >
                    View All →
                  </button>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="text-slate-400 border-b border-slate-800">
                        <th className="pb-2.5">Document</th>
                        <th className="pb-2.5">Risk Score</th>
                        <th className="pb-2.5">Severity</th>
                        <th className="pb-2.5">Mode</th>
                        <th className="pb-2.5">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {(stats?.recent_scans || []).map((scan) => (
                        <tr key={scan.id} className="hover:bg-slate-800/30">
                          <td className="py-3 font-medium text-white">{scan.filename}</td>
                          <td className="py-3 font-mono text-purple-300">{scan.risk_score}/100</td>
                          <td className="py-3">
                            <span
                              className="px-2 py-0.5 rounded-full text-[10px] font-semibold"
                              style={{
                                backgroundColor: `${SEVERITY_COLORS[scan.overall_severity]}20`,
                                color: SEVERITY_COLORS[scan.overall_severity],
                              }}
                            >
                              {scan.overall_severity}
                            </span>
                          </td>
                          <td className="py-3 text-blue-300">{scan.processing_mode}</td>
                          <td className="py-3">
                            <button
                              onClick={() => {
                                const full = history.find((h) => h.id === scan.id);
                                if (full) {
                                  setSelectedScan(full);
                                  setActiveTab('inspector');
                                }
                              }}
                              className="text-purple-400 hover:text-purple-300 underline cursor-pointer"
                            >
                              Inspect
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="bg-[#0b0f1d]/90 border border-slate-800/90 rounded-2xl p-5">
                <h3 className="text-sm font-semibold text-white mb-4 flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-blue-400" /> Live Security Audit Trail
                </h3>
                <div className="space-y-3 max-h-64 overflow-y-auto pr-1">
                  {(stats?.audit_logs || []).map((log) => (
                    <div key={log.id} className="p-2.5 rounded-xl bg-[#111629] border border-slate-800/80 text-xs">
                      <div className="flex justify-between text-[10px] text-slate-400">
                        <span className="text-blue-400 font-mono">{log.action}</span>
                        <span>{log.time}</span>
                      </div>
                      <p className="text-slate-200 mt-1 truncate">{log.resource}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* ==================== TAB 2: SINGLE SCANNER ==================== */}
        {activeTab === 'scanner' && (
          <div className="max-w-2xl mx-auto bg-[#0b0f1d]/90 border border-purple-500/30 rounded-2xl p-8 shadow-xl">
            <div className="text-center mb-6">
              <div className="w-14 h-14 mx-auto rounded-2xl bg-purple-600/20 border border-purple-500/40 flex items-center justify-center mb-3">
                <Upload className="w-7 h-7 text-purple-400" />
              </div>
              <h3 className="text-lg font-bold text-white">Upload Confidential Document</h3>
              <p className="text-xs text-slate-400 mt-1">
                Supports PDF, DOCX, and TXT • Detects CNIC, Credentials, Financial IBANs, Emails & Phones
              </p>
            </div>

            <form onSubmit={handleSingleScan} className="space-y-5">
              <label className="block border-2 border-dashed border-slate-700 hover:border-purple-500 rounded-2xl p-8 text-center cursor-pointer transition bg-[#0f1426]/60">
                <input
                  type="file"
                  accept=".pdf,.docx,.txt"
                  onChange={(e) => setSingleFile(e.target.files[0])}
                  className="hidden"
                />
                <p className="text-sm font-medium text-white">
                  {singleFile ? singleFile.name : 'Click to select a PDF, DOCX, or TXT file'}
                </p>
                <p className="text-xs text-slate-500 mt-1">
                  {singleFile ? `${(singleFile.size / 1024).toFixed(1)} KB ready for AI inspection` : 'Max size: 25 MB'}
                </p>
              </label>

              <button
                type="submit"
                disabled={!singleFile || scanningSingle}
                className="w-full py-3.5 rounded-xl bg-gradient-to-r from-purple-600 to-blue-600 hover:from-purple-500 hover:to-blue-500 disabled:opacity-50 text-white font-semibold text-sm shadow-lg shadow-purple-600/25 transition cursor-pointer"
              >
                {scanningSingle ? 'Running AI Detection, Redaction & SHA-256...' : 'Analyze & Protect Document'}
              </button>
            </form>
          </div>
        )}

        {/* ==================== TAB 3: X-RAY REDACTION & RISK INSPECTOR ==================== */}
        {activeTab === 'inspector' && (
          <div className="space-y-6">
            {!selectedScan ? (
              <div className="p-10 text-center bg-[#0b0f1d] rounded-2xl border border-slate-800 text-slate-400 text-sm">
                No document selected. Scan a document first to inspect its risk profile and redaction.
              </div>
            ) : (
              <>
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                  <div className="bg-[#0b0f1d] border border-purple-500/30 rounded-2xl p-6 flex flex-col items-center justify-center text-center">
                    <span className="text-xs uppercase tracking-wider text-slate-400">Overall Threat Score</span>
                    <div
                      className="text-5xl font-black my-3"
                      style={{ color: SEVERITY_COLORS[selectedScan.overall_severity] }}
                    >
                      {selectedScan.risk_score}
                      <span className="text-lg text-slate-500">/100</span>
                    </div>
                    <span
                      className="px-3 py-1 rounded-full text-xs font-bold"
                      style={{
                        backgroundColor: `${SEVERITY_COLORS[selectedScan.overall_severity]}20`,
                        color: SEVERITY_COLORS[selectedScan.overall_severity],
                      }}
                    >
                      {selectedScan.overall_severity} Risk
                    </span>
                    <p className="text-[11px] text-slate-500 mt-3 font-mono break-all">
                      SHA-256: {selectedScan.file_hash?.slice(0, 24)}...
                    </p>
                  </div>

                  <div className="lg:col-span-2 bg-[#0b0f1d] border border-slate-800 rounded-2xl p-6 space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="text-base font-bold text-white">{selectedScan.filename}</h3>
                      <div className="flex gap-2">
                        {selectedScan.id && (
                          <a
                            href={`${API}/documents/download-masked/${selectedScan.id}`}
                            className="px-3 py-1.5 rounded-lg bg-blue-600/20 border border-blue-500/40 text-blue-300 text-xs flex items-center gap-1.5 hover:bg-blue-600/30"
                          >
                            <Download className="w-3.5 h-3.5" /> Download Masked File
                          </a>
                        )}
                        <button
                          onClick={() => setActiveTab('report')}
                          className="px-3 py-1.5 rounded-lg bg-purple-600/20 border border-purple-500/40 text-purple-300 text-xs flex items-center gap-1.5 hover:bg-purple-600/30 cursor-pointer"
                        >
                          <Printer className="w-3.5 h-3.5" /> Security Report
                        </button>
                      </div>
                    </div>

                    <div className="p-3.5 rounded-xl bg-purple-950/20 border border-purple-500/20">
                      <span className="text-xs font-semibold text-purple-300 block mb-1">
                        Explainable AI Risk Reasoning:
                      </span>
                      <p className="text-xs text-slate-300 leading-relaxed">{selectedScan.explanation}</p>
                    </div>

                    <div>
                      <span className="text-xs font-semibold text-blue-300 block mb-1.5">
                        Recommended Security Controls:
                      </span>
                      <ul className="space-y-1 text-xs text-slate-400">
                        {(selectedScan.recommendations || []).map((rec, i) => (
                          <li key={i} className="flex items-center gap-2">
                            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" /> {rec}
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  <div className="bg-[#0b0f1d] border border-red-500/30 rounded-2xl p-5">
                    <div className="flex items-center justify-between mb-3">
                      <span className="text-xs font-bold text-red-400 uppercase tracking-wider">
                        Original Extracted Content (Restricted)
                      </span>
                      <span className="text-[11px] text-slate-500">
                        {(selectedScan.entities || []).length} Entities Flagged
                      </span>
                    </div>
                    <pre className="p-4 rounded-xl bg-[#070912] border border-slate-800 text-xs text-slate-300 whitespace-pre-wrap font-mono h-64 overflow-y-auto">
                      {selectedScan.original_preview || 'No preview available.'}
                    </pre>
                  </div>

                  <div className="bg-[#0b0f1d] border border-emerald-500/30 rounded-2xl p-5">
                    <div className="flex items-center justify-between mb-3">
                      <span className="text-xs font-bold text-emerald-400 uppercase tracking-wider">
                        AI Redacted / Masked Output (Safe to Share)
                      </span>
                      <span className="text-[11px] text-emerald-400">PII Sanitized</span>
                    </div>
                    <pre className="p-4 rounded-xl bg-[#070912] border border-slate-800 text-xs text-emerald-200 whitespace-pre-wrap font-mono h-64 overflow-y-auto">
                      {selectedScan.masked_preview || 'No masked output available.'}
                    </pre>
                  </div>
                </div>
              </>
            )}
          </div>
        )}

        {/* ==================== TAB 4: PDC PARALLEL LAB ==================== */}
        {activeTab === 'pdc' && (
          <div className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="bg-[#0b0f1d] border border-blue-500/30 rounded-2xl p-6 space-y-5">
                <div className="flex items-center gap-2 text-blue-400 font-bold text-sm">
                  <Cpu className="w-5 h-5" /> Concurrent Worker Configuration
                </div>

                <div>
                  <label className="block text-xs text-slate-400 mb-1.5">
                    Parallel Worker Pool Size: <span className="text-white font-bold">{workers} Workers</span>
                  </label>
                  <input
                    type="range"
                    min="1"
                    max="8"
                    value={workers}
                    onChange={(e) => setWorkers(Number(e.target.value))}
                    className="w-full accent-purple-500"
                  />
                  <div className="flex justify-between text-[10px] text-slate-500">
                    <span>1 (Serial)</span>
                    <span>2</span>
                    <span>4</span>
                    <span>8 Workers</span>
                  </div>
                </div>

                <div>
                  <label className="block text-xs text-slate-400 mb-1.5">Python Concurrency Executor</label>
                  <select
                    value={executorType}
                    onChange={(e) => setExecutorType(e.target.value)}
                    className="w-full px-3 py-2 rounded-xl bg-[#111629] border border-slate-700 text-xs text-white"
                  >
                    <option value="thread">ThreadPoolExecutor (I/O + Shared Memory)</option>
                    <option value="process">ProcessPoolExecutor (Multi-Core CPU)</option>
                  </select>
                </div>

                <div className="pt-3 border-t border-slate-800 space-y-3">
                  <span className="text-xs font-semibold text-purple-300 block">
                    Option A: Synthetic Dataset Experiment
                  </span>
                  <div className="flex items-center gap-2">
                    <input
                      type="number"
                      min="4"
                      max="40"
                      value={synthCount}
                      onChange={(e) => setSynthCount(Number(e.target.value))}
                      className="w-20 px-3 py-2 rounded-xl bg-[#111629] border border-slate-700 text-xs text-white"
                    />
                    <button
                      type="button"
                      disabled={runningPdc}
                      onClick={handleSyntheticExperiment}
                      className="flex-1 py-2.5 px-3 rounded-xl bg-gradient-to-r from-purple-600 to-blue-600 hover:from-purple-500 hover:to-blue-500 text-white text-xs font-semibold cursor-pointer"
                    >
                      {runningPdc ? 'Benchmarking...' : `Run ${synthCount}-Doc Benchmark`}
                    </button>
                  </div>
                </div>

                <form onSubmit={handlePdcBatch} className="pt-3 border-t border-slate-800 space-y-3">
                  <span className="text-xs font-semibold text-blue-300 block">
                    Option B: Multi-File Batch Upload
                  </span>
                  <input
                    type="file"
                    multiple
                    accept=".pdf,.docx,.txt"
                    onChange={(e) => setPdcFiles(e.target.files)}
                    className="w-full text-xs text-slate-400 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:bg-slate-800 file:text-white"
                  />
                  <button
                    type="submit"
                    disabled={!pdcFiles.length || runningPdc}
                    className="w-full py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
                  >
                    Process Batch Concurrently
                  </button>
                </form>
              </div>

              <div className="lg:col-span-2 bg-[#0b0f1d] border border-slate-800 rounded-2xl p-6">
                {!pdcResult ? (
                  <div className="h-full flex flex-col items-center justify-center text-center py-16">
                    <Zap className="w-10 h-10 text-purple-400 mb-3" />
                    <h4 className="text-sm font-bold text-white">Ready for PDC Performance Evaluation</h4>
                    <p className="text-xs text-slate-400 max-w-md mt-1">
                      Select your worker count and run the Synthetic Experiment or Batch Upload to measure actual
                      Sequential vs Parallel execution time, Speedup, and Efficiency.
                    </p>
                  </div>
                ) : (
                  <div className="space-y-6">
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                      <div className="p-3.5 rounded-xl bg-[#111629] border border-slate-800">
                        <span className="text-[11px] text-slate-400">Sequential Time</span>
                        <div className="text-xl font-bold text-red-400 mt-1">
                          {pdcResult.sequential_time_sec}s
                        </div>
                      </div>
                      <div className="p-3.5 rounded-xl bg-[#111629] border border-slate-800">
                        <span className="text-[11px] text-slate-400">Parallel ({pdcResult.num_workers}W)</span>
                        <div className="text-xl font-bold text-emerald-400 mt-1">
                          {pdcResult.parallel_time_sec}s
                        </div>
                      </div>
                      <div className="p-3.5 rounded-xl bg-[#111629] border border-purple-500/30">
                        <span className="text-[11px] text-purple-300">Measured Speedup</span>
                        <div className="text-xl font-bold text-white mt-1">{pdcResult.speedup}x</div>
                      </div>
                      <div className="p-3.5 rounded-xl bg-[#111629] border border-blue-500/30">
                        <span className="text-[11px] text-blue-300">Parallel Efficiency</span>
                        <div className="text-xl font-bold text-cyan-300 mt-1">
                          {pdcResult.efficiency_percent}%
                        </div>
                      </div>
                    </div>

                    <div className="h-60">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart
                          data={[
                            { mode: 'Sequential (1 Worker)', time: pdcResult.sequential_time_sec },
                            { mode: `Parallel (${pdcResult.num_workers} Workers)`, time: pdcResult.parallel_time_sec },
                          ]}
                        >
                          <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                          <XAxis dataKey="mode" stroke="#94a3b8" fontSize={12} />
                          <YAxis stroke="#94a3b8" fontSize={12} unit="s" />
                          <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#3b82f6' }} />
                          <Bar dataKey="time" fill="#3b82f6" radius={[8, 8, 0, 0]} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>

                    <div className="p-3 rounded-xl bg-blue-950/20 border border-blue-500/20 text-xs text-slate-300">
                      <strong>PDC Formula Verification:</strong> Speedup = {pdcResult.sequential_time_sec}s /{' '}
                      {pdcResult.parallel_time_sec}s = <strong>{pdcResult.speedup}x</strong> | Efficiency = (
                      {pdcResult.speedup} / {pdcResult.num_workers}) × 100 ={' '}
                      <strong>{pdcResult.efficiency_percent}%</strong> (Saved {pdcResult.time_saved_percent}% execution
                      time across {pdcResult.total_documents} documents).
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {/* ==================== TAB 5: CLOUD VAULT & HISTORY ==================== */}
        {activeTab === 'vault' && (
          <div className="bg-[#0b0f1d] border border-slate-800 rounded-2xl p-6">
            <h3 className="text-sm font-bold text-white mb-4">Protected Cloud Documents & Scan Ledger</h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="text-slate-400 border-b border-slate-800">
                    <th className="pb-3">Filename</th>
                    <th className="pb-3">SHA-256 Digest</th>
                    <th className="pb-3">Risk</th>
                    <th className="pb-3">Encryption & Cloud</th>
                    <th className="pb-3">Timestamp</th>
                    <th className="pb-3">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {history.map((item) => (
                    <tr key={item.id} className="hover:bg-slate-800/30">
                      <td className="py-3.5 font-semibold text-white">{item.filename}</td>
                      <td className="py-3.5 font-mono text-slate-400">{item.file_hash?.slice(0, 16)}...</td>
                      <td className="py-3.5">
                        <span
                          className="px-2.5 py-0.5 rounded-full text-[10px] font-bold"
                          style={{
                            backgroundColor: `${SEVERITY_COLORS[item.overall_severity]}20`,
                            color: SEVERITY_COLORS[item.overall_severity],
                          }}
                        >
                          {item.risk_score} ({item.overall_severity})
                        </span>
                      </td>
                      <td className="py-3.5 text-emerald-400">{item.encryption_status}</td>
                      <td className="py-3.5 text-slate-400">{item.created_at}</td>
                      <td className="py-3.5 flex gap-3">
                        <button
                          onClick={() => {
                            setSelectedScan(item);
                            setActiveTab('inspector');
                          }}
                          className="text-purple-400 hover:underline cursor-pointer"
                        >
                          Inspect
                        </button>
                        <a
                          href={`${API}/documents/download-masked/${item.id}`}
                          className="text-blue-400 hover:underline"
                        >
                          Masked File
                        </a>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* ==================== TAB 6: PRINTABLE SECURITY REPORT ==================== */}
        {activeTab === 'report' && (
          <div className="max-w-3xl mx-auto bg-[#0b0f1d] border border-slate-700 rounded-2xl p-8 space-y-6">
            <div className="flex items-center justify-between border-b border-slate-800 pb-4">
              <div>
                <h2 className="text-xl font-bold text-white">SENTINEL AI — Security Audit Certificate</h2>
                <p className="text-xs text-slate-400">Automated PII Detection, Redaction & Integrity Verification</p>
              </div>
              <button
                onClick={() => window.print()}
                className="px-4 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold flex items-center gap-2 no-print cursor-pointer"
              >
                <Printer className="w-4 h-4" /> Print / Save as PDF
              </button>
            </div>

            {selectedScan ? (
              <div className="space-y-4 text-xs">
                <div className="grid grid-cols-2 gap-4 p-4 rounded-xl bg-[#111629]">
                  <div>
                    <span className="text-slate-400">Document Name:</span>
                    <p className="font-bold text-white text-sm mt-0.5">{selectedScan.filename}</p>
                  </div>
                  <div>
                    <span className="text-slate-400">Overall Risk Assessment:</span>
                    <p className="font-bold text-red-400 text-sm mt-0.5">
                      {selectedScan.risk_score}/100 ({selectedScan.overall_severity})
                    </p>
                  </div>
                  <div className="col-span-2">
                    <span className="text-slate-400">SHA-256 Integrity Hash:</span>
                    <p className="font-mono text-blue-300 mt-0.5 break-all">{selectedScan.file_hash}</p>
                  </div>
                </div>

                <div>
                  <h4 className="font-bold text-white mb-2">Explainable AI Findings:</h4>
                  <p className="text-slate-300 leading-relaxed">{selectedScan.explanation}</p>
                </div>

                <div>
                  <h4 className="font-bold text-white mb-2">Detected Sensitive Entities ({selectedScan.entities?.length || 0}):</h4>
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                    {(selectedScan.entities || []).map((ent, idx) => (
                      <div key={idx} className="p-2.5 rounded-lg bg-[#111629] border border-slate-800">
                        <span className="font-bold text-purple-300 block">{ent.entity_type}</span>
                        <span className="text-slate-400 font-mono">{ent.masked_preview}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ) : (
              <p className="text-xs text-slate-400">Scan or select a document to generate its PDF audit report.</p>
            )}
          </div>
        )}
      </main>
    </div>
  );
}