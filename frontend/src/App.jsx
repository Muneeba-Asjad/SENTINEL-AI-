import React, { useState, useEffect } from 'react';
import axios from 'axios';
import {
  Shield, ShieldAlert, Cpu, Cloud, FileText, Lock, Activity,
  Upload, CheckCircle2, AlertTriangle, Zap, Download, Printer,
  LogOut, Terminal, Sparkles, Eye, Layers, Gauge, KeyRound,
  Search, ArrowUpRight, Server, FileCheck2
} from 'lucide-react';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer,
  PieChart, Pie, Cell, CartesianGrid, Legend, AreaChart, Area
} from 'recharts';

const API = 'http://127.0.0.1:8000/api';

const SEVERITY_COLORS = {
  Critical: '#f43f5e',
  High: '#fb923c',
  Medium: '#facc15',
  Low: '#10b981',
};

// Animated Circular SVG Threat Gauge
function ThreatRadialGauge({ score = 0, severity = 'Low' }) {
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.min(100, Math.max(0, score));
  const offset = circumference - (clamped / 100) * circumference;
  const strokeColor = SEVERITY_COLORS[severity] || '#38bdf8';

  return (
    <div className="relative w-36 h-36 flex items-center justify-center">
      <svg className="w-full h-full -rotate-90" viewBox="0 0 128 128">
        <circle
          cx="64"
          cy="64"
          r={radius}
          stroke="rgba(148, 163, 184, 0.14)"
          strokeWidth="10"
          fill="transparent"
        />
        <circle
          cx="64"
          cy="64"
          r={radius}
          stroke={strokeColor}
          strokeWidth="10"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          strokeLinecap="round"
          fill="transparent"
          style={{
            transition: 'stroke-dashoffset 0.8s ease-out',
            filter: `drop-shadow(0 0 8px ${strokeColor}80)`,
          }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-3xl font-black tracking-tight text-white">{clamped}</span>
        <span className="text-[10px] uppercase tracking-widest text-slate-400">Risk Index</span>
      </div>
    </div>
  );
}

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
  const [searchQuery, setSearchQuery] = useState('');

  // Single Scan States
  const [singleFile, setSingleFile] = useState(null);
  const [scanningSingle, setScanningSingle] = useState(false);

  // PDC Lab States
  const [pdcFiles, setPdcFiles] = useState([]);
  const [workers, setWorkers] = useState(4);
  const [executorType, setExecutorType] = useState('thread');
  const [synthCount, setSynthCount] = useState(16);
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
      <div className="min-h-screen cyber-grid flex items-center justify-center p-4 relative overflow-hidden">
        <div className="absolute -top-40 -left-40 w-[500px] h-[500px] bg-purple-600/20 rounded-full blur-[120px] pointer-events-none" />
        <div className="absolute -bottom-40 -right-40 w-[500px] h-[500px] bg-cyan-500/20 rounded-full blur-[120px] pointer-events-none" />

        <div className="w-full max-w-md hud-card rounded-3xl p-8 relative z-10 border border-purple-500/30">
          <div className="flex items-center justify-between mb-6">
            <div className="flex items-center gap-3.5">
              <div className="p-3 rounded-2xl bg-gradient-to-br from-purple-600 via-indigo-600 to-cyan-500 shadow-lg shadow-purple-500/30">
                <Shield className="w-7 h-7 text-white" />
              </div>
              <div>
                <h1 className="text-2xl font-black tracking-wider bg-gradient-to-r from-white via-purple-200 to-cyan-300 bg-clip-text text-transparent">
                  SENTINEL AI
                </h1>
                <p className="text-[11px] uppercase tracking-widest text-cyan-400 font-semibold">
                  Zero-Trust SOC & PDC Core
                </p>
              </div>
            </div>
            <span className="px-2.5 py-1 rounded-full text-[10px] font-mono bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
              v2.0 LIVE
            </span>
          </div>

          <div className="flex bg-[#080b16] p-1 rounded-xl mb-6 border border-slate-800/90">
            <button
              type="button"
              onClick={() => setAuthMode('login')}
              className={`flex-1 py-2 text-xs font-semibold uppercase tracking-wider rounded-lg transition cursor-pointer ${
                authMode === 'login'
                  ? 'bg-gradient-to-r from-purple-600 to-cyan-600 text-white shadow-md'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Operator Login
            </button>
            <button
              type="button"
              onClick={() => setAuthMode('register')}
              className={`flex-1 py-2 text-xs font-semibold uppercase tracking-wider rounded-lg transition cursor-pointer ${
                authMode === 'register'
                  ? 'bg-gradient-to-r from-purple-600 to-cyan-600 text-white shadow-md'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Provision Clearance
            </button>
          </div>

          {authError && (
            <div className="mb-4 p-3 rounded-xl bg-rose-500/10 border border-rose-500/40 text-rose-300 text-xs">
              {authError}
            </div>
          )}

          <form onSubmit={handleAuth} className="space-y-4">
            {authMode === 'register' && (
              <div>
                <label className="block text-[11px] uppercase tracking-wider text-slate-400 mb-1">Full Name</label>
                <input
                  type="text"
                  required
                  placeholder="Novera"
                  value={authForm.full_name}
                  onChange={(e) => setAuthForm({ ...authForm, full_name: e.target.value })}
                  className="w-full px-4 py-2.5 rounded-xl bg-[#090d1c] border border-slate-700/80 text-sm text-white focus:outline-none focus:border-cyan-400"
                />
              </div>
            )}
            <div>
              <label className="block text-[11px] uppercase tracking-wider text-slate-400 mb-1">Security Email</label>
              <input
                type="email"
                required
                placeholder="analyst@sentinel.ai"
                value={authForm.email}
                onChange={(e) => setAuthForm({ ...authForm, email: e.target.value })}
                className="w-full px-4 py-2.5 rounded-xl bg-[#090d1c] border border-slate-700/80 text-sm text-white focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div>
              <label className="block text-[11px] uppercase tracking-wider text-slate-400 mb-1">Access Key</label>
              <input
                type="password"
                required
                placeholder="••••••••"
                value={authForm.password}
                onChange={(e) => setAuthForm({ ...authForm, password: e.target.value })}
                className="w-full px-4 py-2.5 rounded-xl bg-[#090d1c] border border-slate-700/80 text-sm text-white focus:outline-none focus:border-cyan-400"
              />
            </div>
            {authMode === 'register' && (
              <div>
                <label className="block text-[11px] uppercase tracking-wider text-slate-400 mb-1">RBAC Clearance</label>
                <select
                  value={authForm.role}
                  onChange={(e) => setAuthForm({ ...authForm, role: e.target.value })}
                  className="w-full px-4 py-2.5 rounded-xl bg-[#090d1c] border border-slate-700/80 text-sm text-white focus:outline-none focus:border-cyan-400"
                >
                  <option value="Admin">Admin (Full Cloud & Decrypt Access)</option>
                  <option value="Analyst">Analyst (Scan & Redact Access)</option>
                  <option value="Viewer">Viewer (Read-Only Audit Access)</option>
                </select>
              </div>
            )}

            <button
              type="submit"
              className="w-full py-3 rounded-xl bg-gradient-to-r from-purple-600 via-indigo-600 to-cyan-600 hover:from-purple-500 hover:to-cyan-500 text-white font-bold text-sm shadow-lg shadow-purple-600/30 transition cursor-pointer"
            >
              {authMode === 'login' ? 'Initialize Command Session' : 'Activate Operator Profile'}
            </button>
          </form>

          <button
            type="button"
            onClick={() => setUser({ full_name: 'Novera (Lead)', email: 'novera@sentinel.ai', role: 'Admin' })}
            className="w-full mt-4 py-2.5 rounded-xl border border-cyan-500/30 bg-cyan-500/10 hover:bg-cyan-500/20 text-xs font-semibold text-cyan-300 transition cursor-pointer flex items-center justify-center gap-2"
          >
            <Zap className="w-3.5 h-3.5" /> Quick Demo Bypass (SOC Admin)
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

  const filteredHistory = history.filter((item) =>
    item.filename?.toLowerCase().includes(searchQuery.toLowerCase())
  );

  // ==================== MAIN COMMAND CENTER ====================
  return (
    <div className="min-h-screen cyber-grid text-slate-200 flex">
      {/* LEFT TACTICAL SIDEBAR */}
      <aside className="w-68 bg-[#060914]/95 backdrop-blur-2xl border-r border-purple-500/20 flex flex-col justify-between p-5 no-print shrink-0">
        <div>
          <div className="flex items-center gap-3.5 pb-6 border-b border-slate-800/80">
            <div className="p-2.5 rounded-2xl bg-gradient-to-br from-purple-600 via-indigo-600 to-cyan-500 shadow-lg shadow-purple-600/30">
              <Shield className="w-6 h-6 text-white" />
            </div>
            <div>
              <h1 className="font-black text-lg tracking-wider bg-gradient-to-r from-white via-purple-200 to-cyan-300 bg-clip-text text-transparent">
                SENTINEL AI
              </h1>
              <div className="flex items-center gap-1.5 mt-0.5">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-ping" />
                <span className="text-[10px] uppercase tracking-widest text-cyan-400 font-bold">
                  SOC & PDC Active
                </span>
              </div>
            </div>
          </div>

          <div className="mt-5 mb-2 px-2 text-[10px] font-bold uppercase tracking-widest text-slate-500">
            Command Modules
          </div>
          <nav className="space-y-1.5">
            {[
              { id: 'dashboard', label: 'Command Telemetry', icon: Activity },
              { id: 'scanner', label: 'AI Threat Scanner', icon: Upload, badge: 'AI' },
              { id: 'inspector', label: 'X-Ray Redaction', icon: Eye },
              { id: 'pdc', label: 'PDC Parallel Lab', icon: Cpu, badge: 'PDC' },
              { id: 'vault', label: 'AES-256 Cloud Vault', icon: Cloud },
              { id: 'report', label: 'Audit Certificate', icon: FileText },
            ].map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setActiveTab(item.id)}
                  className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-sm font-medium transition-all cursor-pointer ${
                    active
                      ? 'bg-gradient-to-r from-purple-600/30 via-indigo-600/20 to-cyan-500/20 text-white border border-cyan-400/40 shadow-[0_0_25px_rgba(56,189,248,0.18)]'
                      : 'text-slate-400 hover:text-white hover:bg-slate-800/40 border border-transparent'
                  }`}
                >
                  <span className="flex items-center gap-3">
                    <Icon className={`w-4 h-4 ${active ? 'text-cyan-400' : 'text-slate-400'}`} />
                    {item.label}
                  </span>
                  {item.badge && (
                    <span
                      className={`text-[10px] font-bold px-2 py-0.5 rounded-md border ${
                        item.badge === 'PDC'
                          ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30'
                          : 'bg-purple-500/15 text-purple-300 border-purple-500/30'
                      }`}
                    >
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          {/* CRYPTO TELEMETRY WIDGET IN SIDEBAR */}
          <div className="mt-6 p-3.5 rounded-2xl bg-[#0b1022]/90 border border-slate-800/90 space-y-2.5">
            <div className="text-[10px] font-bold uppercase tracking-widest text-slate-400 flex items-center gap-1.5">
              <KeyRound className="w-3.5 h-3.5 text-purple-400" /> Active Security Stack
            </div>
            <div className="flex items-center justify-between text-[11px]">
              <span className="text-slate-400">Cipher</span>
              <span className="font-mono text-emerald-400">AES-256-GCM</span>
            </div>
            <div className="flex items-center justify-between text-[11px]">
              <span className="text-slate-400">Integrity</span>
              <span className="font-mono text-cyan-400">SHA-256</span>
            </div>
            <div className="flex items-center justify-between text-[11px]">
              <span className="text-slate-400">Cloud KMS</span>
              <span className="font-mono text-purple-300">AWS Ready</span>
            </div>
          </div>
        </div>

        <div className="pt-4 border-t border-slate-800/80">
          <div className="p-3 rounded-2xl bg-gradient-to-r from-[#0e1429] to-[#121933] border border-purple-500/25 mb-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-white">{user.full_name}</span>
              <span className="text-[10px] font-bold px-2 py-0.5 rounded-full bg-cyan-500/20 text-cyan-300 border border-cyan-500/30">
                {user.role}
              </span>
            </div>
            <p className="text-[11px] text-slate-400 truncate mt-0.5">{user.email}</p>
          </div>
          <button
            onClick={handleLogout}
            className="w-full flex items-center justify-center gap-2 py-2 rounded-xl text-xs font-medium text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 border border-transparent hover:border-rose-500/30 transition cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" /> Terminate Session
          </button>
        </div>
      </aside>

      {/* MAIN CONTENT AREA */}
      <main className="flex-1 p-6 lg:p-8 overflow-y-auto">
        {/* TOP HUD HEADER */}
        <header className="hud-card rounded-2xl p-4 px-6 flex flex-wrap items-center justify-between gap-4 mb-7 no-print">
          <div>
            <div className="flex items-center gap-2 text-[11px] font-mono text-cyan-400 uppercase tracking-widest">
              <Server className="w-3.5 h-3.5" /> SENTINEL-CORE // CLUSTER NODE 01
            </div>
            <h2 className="text-xl lg:text-2xl font-black text-white mt-0.5">
              {activeTab === 'dashboard' && 'Security Operations & Risk Telemetry'}
              {activeTab === 'scanner' && 'AI Sensitive Data Ingestion Engine'}
              {activeTab === 'inspector' && 'Explainable AI & X-Ray Redaction'}
              {activeTab === 'pdc' && 'Parallel & Distributed Computing (PDC) Lab'}
              {activeTab === 'vault' && 'AES-256-GCM Encrypted Cloud Vault'}
              {activeTab === 'report' && 'Executive Compliance Audit Certificate'}
            </h2>
          </div>

          <div className="flex items-center gap-3">
            <div className="hidden sm:flex items-center gap-2 px-3.5 py-2 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs font-medium">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
              Pipeline Armed
            </div>
            <button
              onClick={() => setActiveTab('pdc')}
              className="px-3.5 py-2 rounded-xl bg-[#0e152b] hover:bg-[#151f3d] border border-cyan-500/30 text-cyan-300 text-xs font-semibold flex items-center gap-1.5 transition cursor-pointer"
            >
              <Gauge className="w-3.5 h-3.5" /> PDC Lab
            </button>
            <button
              onClick={() => setActiveTab('scanner')}
              className="px-4 py-2 rounded-xl bg-gradient-to-r from-purple-600 to-cyan-600 hover:from-purple-500 hover:to-cyan-500 text-white text-xs font-bold flex items-center gap-2 shadow-lg shadow-purple-600/25 cursor-pointer"
            >
              <Sparkles className="w-3.5 h-3.5" /> Scan Document
            </button>
          </div>
        </header>

        {/* ==================== TAB 1: DASHBOARD ==================== */}
        {activeTab === 'dashboard' && (
          <div className="space-y-6">
            {/* TOP 4 NEON KPI CARDS */}
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-5">
              {[
                {
                  title: 'Protected Documents',
                  value: stats?.total_scanned ?? 0,
                  sub: 'SHA-256 Digest Verified',
                  icon: FileCheck2,
                  gradient: 'from-cyan-500 to-blue-600',
                  badge: 'INDEXED',
                },
                {
                  title: 'Critical Threat Alerts',
                  value: stats?.critical_count ?? 0,
                  sub: 'Auto-Masked & Encrypted',
                  icon: ShieldAlert,
                  gradient: 'from-rose-500 to-pink-600',
                  badge: 'HIGH PRIORITY',
                },
                {
                  title: 'High Risk Assets',
                  value: stats?.high_count ?? 0,
                  sub: 'Zero-Trust Policy Enforced',
                  icon: AlertTriangle,
                  gradient: 'from-amber-500 to-orange-600',
                  badge: 'RESTRICTED',
                },
                {
                  title: 'Mean Threat Index',
                  value: `${stats?.average_risk_score ?? 0}%`,
                  sub: 'Weighted AI/NLP Risk Score',
                  icon: Lock,
                  gradient: 'from-purple-500 to-indigo-600',
                  badge: 'AI SCORED',
                },
              ].map((card, idx) => {
                const Icon = card.icon;
                return (
                  <div key={idx} className="hud-card rounded-2xl p-5 relative overflow-hidden group">
                    <div className={`absolute -right-6 -top-6 w-24 h-24 rounded-full bg-gradient-to-br ${card.gradient} opacity-15 blur-xl group-hover:opacity-25 transition`} />
                    <div className="flex items-center justify-between mb-3">
                      <span className="text-[11px] font-bold uppercase tracking-wider text-slate-400">
                        {card.title}
                      </span>
                      <div className={`p-2.5 rounded-xl bg-gradient-to-br ${card.gradient} shadow-lg`}>
                        <Icon className="w-4 h-4 text-white" />
                      </div>
                    </div>
                    <div className="flex items-baseline justify-between">
                      <div className="text-3xl font-black text-white tracking-tight">{card.value}</div>
                      <span className="text-[9px] font-mono px-2 py-0.5 rounded bg-slate-800/90 text-slate-300 border border-slate-700">
                        {card.badge}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 mt-2">{card.sub}</p>
                  </div>
                );
              })}
            </div>

            {/* ANALYTICS CHARTS ROW */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-2 hud-card rounded-2xl p-6">
                <div className="flex items-center justify-between mb-4">
                  <div>
                    <h3 className="text-sm font-bold text-white">Sensitive Entity Telemetry</h3>
                    <p className="text-[11px] text-slate-400">Detected PII, Credentials & Financial Identifiers</p>
                  </div>
                  <span className="text-[10px] font-mono px-2.5 py-1 rounded-lg bg-purple-500/15 text-purple-300 border border-purple-500/30">
                    NLP + REGEX HYBRID
                  </span>
                </div>
                <div className="h-64">
                  {stats?.category_distribution?.length > 0 ? (
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={stats.category_distribution}>
                        <defs>
                          <linearGradient id="cyberBar" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor="#a855f7" stopOpacity={0.95} />
                            <stop offset="100%" stopColor="#06b6d4" stopOpacity={0.65} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                        <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                        <YAxis stroke="#94a3b8" fontSize={11} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: '#090d1c',
                            borderColor: '#06b6d4',
                            borderRadius: '12px',
                            color: '#fff',
                          }}
                        />
                        <Bar dataKey="value" fill="url(#cyberBar)" radius={[8, 8, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  ) : (
                    <div className="h-full flex flex-col items-center justify-center text-slate-500 text-xs border border-dashed border-slate-800 rounded-xl">
                      <Sparkles className="w-6 h-6 text-purple-400 mb-2" />
                      <p>No telemetry captured yet. Scan a document or launch a PDC benchmark!</p>
                    </div>
                  )}
                </div>
              </div>

              <div className="hud-card rounded-2xl p-6 flex flex-col justify-between">
                <div>
                  <h3 className="text-sm font-bold text-white">Threat Severity Matrix</h3>
                  <p className="text-[11px] text-slate-400">Real-time risk classification</p>
                </div>
                <div className="h-60">
                  {severityPieData.length > 0 ? (
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={severityPieData}
                          dataKey="value"
                          nameKey="name"
                          innerRadius={52}
                          outerRadius={80}
                          paddingAngle={5}
                        >
                          {severityPieData.map((entry) => (
                            <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] || '#38bdf8'} />
                          ))}
                        </Pie>
                        <Tooltip
                          contentStyle={{
                            backgroundColor: '#090d1c',
                            borderColor: '#8b5cf6',
                            borderRadius: '12px',
                          }}
                        />
                        <Legend />
                      </PieChart>
                    </ResponsiveContainer>
                  ) : (
                    <div className="h-full flex items-center justify-center text-slate-500 text-xs">
                      Awaiting first scan payload
                    </div>
                  )}
                </div>
              </div>
            </div>

            {/* RECENT SCANS & LIVE AUDIT STREAM */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-2 hud-card rounded-2xl p-6">
                <div className="flex items-center justify-between mb-4">
                  <h3 className="text-sm font-bold text-white">Recent Encrypted & Redacted Scans</h3>
                  <button
                    onClick={() => setActiveTab('vault')}
                    className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center gap-1 cursor-pointer"
                  >
                    Open Vault <ArrowUpRight className="w-3.5 h-3.5" />
                  </button>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="text-slate-400 border-b border-slate-800/90 uppercase text-[10px] tracking-wider">
                        <th className="pb-3">Document</th>
                        <th className="pb-3">Risk Score</th>
                        <th className="pb-3">Severity</th>
                        <th className="pb-3">Engine Mode</th>
                        <th className="pb-3 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {(stats?.recent_scans || []).map((scan) => (
                        <tr key={scan.id} className="hover:bg-cyan-500/5 transition">
                          <td className="py-3.5 font-semibold text-white">{scan.filename}</td>
                          <td className="py-3.5 font-mono text-cyan-300">{scan.risk_score}/100</td>
                          <td className="py-3.5">
                            <span
                              className="px-2.5 py-0.5 rounded-full text-[10px] font-bold"
                              style={{
                                backgroundColor: `${SEVERITY_COLORS[scan.overall_severity]}20`,
                                color: SEVERITY_COLORS[scan.overall_severity],
                                border: `1px solid ${SEVERITY_COLORS[scan.overall_severity]}40`,
                              }}
                            >
                              {scan.overall_severity}
                            </span>
                          </td>
                          <td className="py-3.5 text-purple-300 font-mono text-[11px]">{scan.processing_mode}</td>
                          <td className="py-3.5 text-right">
                            <button
                              onClick={() => {
                                const full = history.find((h) => h.id === scan.id);
                                if (full) {
                                  setSelectedScan(full);
                                  setActiveTab('inspector');
                                }
                              }}
                              className="px-2.5 py-1 rounded-lg bg-purple-500/15 hover:bg-purple-500/25 text-purple-300 border border-purple-500/30 text-[11px] font-semibold cursor-pointer"
                            >
                              X-Ray Inspect
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="hud-card rounded-2xl p-6">
                <h3 className="text-sm font-bold text-white mb-4 flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-cyan-400" /> Live SOC Audit Console
                </h3>
                <div className="space-y-2.5 max-h-64 overflow-y-auto pr-1 font-mono">
                  {(stats?.audit_logs || []).map((log) => (
                    <div key={log.id} className="p-2.5 rounded-xl bg-[#070b18] border border-slate-800/90 text-[11px]">
                      <div className="flex justify-between text-[10px] text-slate-500">
                        <span className="text-cyan-400 font-bold">[{log.action}]</span>
                        <span>{log.time}</span>
                      </div>
                      <p className="text-slate-300 mt-1 truncate">{log.resource}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* ==================== TAB 2: AI THREAT SCANNER ==================== */}
        {activeTab === 'scanner' && (
          <div className="max-w-2xl mx-auto hud-card rounded-3xl p-8 border border-cyan-500/30">
            <div className="text-center mb-6">
              <div className="w-16 h-16 mx-auto rounded-2xl bg-gradient-to-br from-purple-600/30 to-cyan-500/30 border border-cyan-400/40 flex items-center justify-center mb-4 shadow-lg shadow-cyan-500/20">
                <Upload className="w-8 h-8 text-cyan-300" />
              </div>
              <h3 className="text-xl font-black text-white">AI Sensitive Data & Crypto Ingestion</h3>
              <p className="text-xs text-slate-400 mt-1.5">
                Executes SHA-256 Digest → NLP/Regex PII Detection → Auto-Redaction → AES-256-GCM Sealing
              </p>
            </div>

            <form onSubmit={handleSingleScan} className="space-y-5">
              <label className="block border-2 border-dashed border-slate-700 hover:border-cyan-400 rounded-2xl p-10 text-center cursor-pointer transition bg-[#070b18]/80 group">
                <input
                  type="file"
                  accept=".pdf,.docx,.txt"
                  onChange={(e) => setSingleFile(e.target.files[0])}
                  className="hidden"
                />
                <p className="text-sm font-bold text-white group-hover:text-cyan-300 transition">
                  {singleFile ? singleFile.name : 'Drop or Select Confidential Document (.PDF, .DOCX, .TXT)'}
                </p>
                <p className="text-xs text-slate-500 mt-1.5">
                  {singleFile
                    ? `${(singleFile.size / 1024).toFixed(1)} KB staged for zero-trust analysis`
                    : 'Detects CNIC, IBAN, Passwords, API Tokens, Emails & Phone Numbers'}
                </p>
              </label>

              {scanningSingle && (
                <div className="p-4 rounded-xl bg-[#060a15] border border-cyan-500/30 font-mono text-xs space-y-1.5 text-cyan-300">
                  <div className="animate-pulse">&gt; [01] Computing streaming SHA-256 integrity digest...</div>
                  <div className="animate-pulse">&gt; [02] Running Muneeba AI/NLP entity extraction & risk scoring...</div>
                  <div className="animate-pulse">&gt; [03] Sealing redacted artifact with Meerab AES-256-GCM vault...</div>
                </div>
              )}

              <button
                type="submit"
                disabled={!singleFile || scanningSingle}
                className="w-full py-3.5 rounded-xl bg-gradient-to-r from-purple-600 via-indigo-600 to-cyan-600 hover:from-purple-500 hover:to-cyan-500 disabled:opacity-50 text-white font-bold text-sm shadow-lg shadow-cyan-500/20 transition cursor-pointer"
              >
                {scanningSingle ? 'Executing Unified AI + Security Pipeline...' : 'Launch Scan & Encrypt Vault'}
              </button>
            </form>
          </div>
        )}

        {/* ==================== TAB 3: X-RAY REDACTION INSPECTOR ==================== */}
        {activeTab === 'inspector' && (
          <div className="space-y-6">
            {!selectedScan ? (
              <div className="p-12 text-center hud-card rounded-2xl text-slate-400 text-sm">
                No document selected. Scan a file or pick one from the Cloud Vault to launch X-Ray inspection.
              </div>
            ) : (
              <>
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                  <div className="hud-card rounded-2xl p-6 flex flex-col items-center justify-center text-center border border-purple-500/30">
                    <ThreatRadialGauge score={selectedScan.risk_score} severity={selectedScan.overall_severity} />
                    <span
                      className="mt-3 px-3.5 py-1 rounded-full text-xs font-bold uppercase tracking-wider"
                      style={{
                        backgroundColor: `${SEVERITY_COLORS[selectedScan.overall_severity]}20`,
                        color: SEVERITY_COLORS[selectedScan.overall_severity],
                        border: `1px solid ${SEVERITY_COLORS[selectedScan.overall_severity]}50`,
                      }}
                    >
                      {selectedScan.overall_severity} Threat Level
                    </span>
                    <p className="text-[10px] text-slate-400 mt-3 font-mono break-all">
                      SHA-256: {selectedScan.file_hash?.slice(0, 28)}...
                    </p>
                  </div>

                  <div className="lg:col-span-2 hud-card rounded-2xl p-6 space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="text-[10px] font-mono uppercase text-cyan-400">Inspected Artifact</span>
                        <h3 className="text-lg font-black text-white">{selectedScan.filename}</h3>
                      </div>
                      <div className="flex gap-2">
                        {selectedScan.id && (
                          <a
                            href={`${API}/documents/download-masked/${selectedScan.id}`}
                            className="px-3.5 py-2 rounded-xl bg-cyan-500/15 border border-cyan-500/40 text-cyan-300 text-xs font-semibold flex items-center gap-1.5 hover:bg-cyan-500/25"
                          >
                            <Download className="w-3.5 h-3.5" /> Download Masked
                          </a>
                        )}
                        <button
                          onClick={() => setActiveTab('report')}
                          className="px-3.5 py-2 rounded-xl bg-purple-500/15 border border-purple-500/40 text-purple-300 text-xs font-semibold flex items-center gap-1.5 hover:bg-purple-500/25 cursor-pointer"
                        >
                          <Printer className="w-3.5 h-3.5" /> Audit Certificate
                        </button>
                      </div>
                    </div>

                    <div className="p-4 rounded-xl bg-purple-950/25 border border-purple-500/30">
                      <span className="text-xs font-bold text-purple-300 block mb-1">
                        Explainable AI Risk Reasoning:
                      </span>
                      <p className="text-xs text-slate-300 leading-relaxed">{selectedScan.explanation}</p>
                    </div>

                    <div>
                      <span className="text-xs font-bold text-cyan-300 block mb-2">
                        Automated Security & Cloud Enforcement:
                      </span>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                        {(selectedScan.recommendations || []).map((rec, i) => (
                          <div key={i} className="flex items-center gap-2 text-xs text-slate-300 bg-[#080c1a] p-2 rounded-lg border border-slate-800">
                            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" /> {rec}
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                </div>

                {/* SIDE-BY-SIDE X-RAY COMPARISON */}
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  <div className="hud-card rounded-2xl p-5 border border-rose-500/30">
                    <div className="flex items-center justify-between mb-3">
                      <span className="text-xs font-bold text-rose-400 uppercase tracking-wider">
                        Raw Extracted Payload (Unmasked)
                      </span>
                      <span className="text-[11px] font-mono text-rose-300">
                        {(selectedScan.entities || []).length} Entities Flagged
                      </span>
                    </div>
                    <pre className="p-4 rounded-xl bg-[#050811] border border-slate-800 text-xs text-slate-300 whitespace-pre-wrap max-h-72 overflow-y-auto font-mono leading-relaxed">
                      {selectedScan.original_text}
                    </pre>
                  </div>

                  <div className="hud-card rounded-2xl p-5 border border-emerald-500/30">
                    <div className="flex items-center justify-between mb-3">
                      <span className="text-xs font-bold text-emerald-400 uppercase tracking-wider">
                        Zero-Trust Redacted Output (AES-256 Sealed)
                      </span>
                      <span className="text-[11px] font-mono text-emerald-300">DLP SANITIZED</span>
                    </div>
                    <pre className="p-4 rounded-xl bg-[#050811] border border-slate-800 text-xs text-emerald-200 whitespace-pre-wrap max-h-72 overflow-y-auto font-mono leading-relaxed">
                      {selectedScan.masked_text}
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
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* REAL MULTI-FILE BATCH */}
              <div className="hud-card rounded-2xl p-6 border border-cyan-500/30">
                <h3 className="text-base font-bold text-white flex items-center gap-2 mb-1">
                  <Layers className="w-4 h-4 text-cyan-400" /> Parallel Multi-Document Batch Engine
                </h3>
                <p className="text-xs text-slate-400 mb-5">
                  Distribute concurrent AI + AES-256-GCM pipelines across worker pools and compare against sequential baseline.
                </p>

                <form onSubmit={handlePdcBatch} className="space-y-4">
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[11px] uppercase text-slate-400 mb-1.5">Worker Pool Size</label>
                      <div className="grid grid-cols-4 gap-1.5">
                        {[1, 2, 4, 8].map((w) => (
                          <button
                            type="button"
                            key={w}
                            onClick={() => setWorkers(w)}
                            className={`py-2 rounded-lg text-xs font-bold transition cursor-pointer ${
                              workers === w
                                ? 'bg-cyan-500 text-slate-950 shadow-md shadow-cyan-500/30'
                                : 'bg-[#090d1c] text-slate-300 border border-slate-800 hover:border-cyan-500/40'
                            }`}
                          >
                            {w}W
                          </button>
                        ))}
                      </div>
                    </div>

                    <div>
                      <label className="block text-[11px] uppercase text-slate-400 mb-1.5">Execution Model</label>
                      <select
                        value={executorType}
                        onChange={(e) => setExecutorType(e.target.value)}
                        className="w-full px-3 py-2 rounded-lg bg-[#090d1c] border border-slate-800 text-xs text-white focus:border-cyan-400"
                      >
                        <option value="thread">ThreadPoolExecutor (I/O + Crypto)</option>
                        <option value="process">ProcessPoolExecutor (Multi-Core)</option>
                      </select>
                    </div>
                  </div>

                  <label className="block border border-dashed border-slate-700 hover:border-cyan-400 rounded-xl p-5 text-center cursor-pointer bg-[#070b18]">
                    <input
                      type="file"
                      multiple
                      accept=".pdf,.docx,.txt"
                      onChange={(e) => setPdcFiles(Array.from(e.target.files))}
                      className="hidden"
                    />
                    <span className="text-xs font-semibold text-white">
                      {pdcFiles.length > 0
                        ? `${pdcFiles.length} Documents Queued for Parallel Dispatch`
                        : 'Select Multiple Files (Ctrl + Click) for Parallel Batch'}
                    </span>
                  </label>

                  <button
                    type="submit"
                    disabled={!pdcFiles.length || runningPdc}
                    className="w-full py-3 rounded-xl bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 disabled:opacity-50 text-white font-bold text-xs shadow-lg cursor-pointer"
                  >
                    {runningPdc ? 'Executing Parallel Worker Pool...' : `Run ${workers}-Worker Parallel Batch`}
                  </button>
                </form>
              </div>

              {/* SYNTHETIC SCALABILITY EXPERIMENT */}
              <div className="hud-card rounded-2xl p-6 border border-purple-500/30 flex flex-col justify-between">
                <div>
                  <h3 className="text-base font-bold text-white flex items-center gap-2 mb-1">
                    <Cpu className="w-4 h-4 text-purple-400" /> PDC Speedup & Efficiency Stress Test
                  </h3>
                  <p className="text-xs text-slate-400 mb-5">
                    Auto-generates a synthetic workload of N sensitive documents to measure Amdahl Speedup ($S_p = T_1 / T_p$) and Parallel Efficiency ($E_p$).
                  </p>

                  <div className="mb-5">
                    <div className="flex justify-between text-xs mb-1.5">
                      <span className="text-slate-400">Synthetic Workload Size</span>
                      <span className="font-mono font-bold text-purple-300">{synthCount} Documents</span>
                    </div>
                    <input
                      type="range"
                      min="4"
                      max="40"
                      step="4"
                      value={synthCount}
                      onChange={(e) => setSynthCount(Number(e.target.value))}
                      className="w-full accent-purple-500 cursor-pointer"
                    />
                  </div>
                </div>

                <button
                  type="button"
                  onClick={handleSyntheticExperiment}
                  disabled={runningPdc}
                  className="w-full py-3 rounded-xl bg-gradient-to-r from-purple-600 to-indigo-600 hover:from-purple-500 hover:to-indigo-500 disabled:opacity-50 text-white font-bold text-xs shadow-lg shadow-purple-600/25 cursor-pointer"
                >
                  {runningPdc ? 'Benchmarking Sequential vs Parallel...' : `Launch ${synthCount}-Doc PDC Speedup Benchmark`}
                </button>
              </div>
            </div>

            {/* BENCHMARK METRICS & VISUAL COMPARISON */}
            {pdcResult && (
              <div className="hud-card rounded-2xl p-6 border border-emerald-500/30 space-y-6">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-base font-black text-white">
                    PDC Telemetry Report — {pdcResult.total_documents} Docs across {pdcResult.num_workers} Workers
                  </h3>
                  <span className="text-xs font-mono px-3 py-1 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                    SPEEDUP: {pdcResult.speedup}x
                  </span>
                </div>

                <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                  <div className="p-4 rounded-xl bg-[#070b18] border border-slate-800">
                    <span className="text-[11px] text-slate-400">Sequential Baseline (T1)</span>
                    <div className="text-2xl font-black text-slate-200 mt-1">{pdcResult.sequential_time_sec}s</div>
                  </div>
                  <div className="p-4 rounded-xl bg-[#070b18] border border-cyan-500/30">
                    <span className="text-[11px] text-cyan-400">Parallel Execution (Tp)</span>
                    <div className="text-2xl font-black text-cyan-300 mt-1">{pdcResult.parallel_time_sec}s</div>
                  </div>
                  <div className="p-4 rounded-xl bg-[#070b18] border border-purple-500/30">
                    <span className="text-[11px] text-purple-400">Speedup Factor (Sp)</span>
                    <div className="text-2xl font-black text-purple-300 mt-1">{pdcResult.speedup}x</div>
                  </div>
                  <div className="p-4 rounded-xl bg-[#070b18] border border-emerald-500/30">
                    <span className="text-[11px] text-emerald-400">Parallel Efficiency (Ep)</span>
                    <div className="text-2xl font-black text-emerald-300 mt-1">{pdcResult.efficiency_percent}%</div>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {/* ==================== TAB 5: CLOUD VAULT & HISTORY ==================== */}
        {activeTab === 'vault' && (
          <div className="hud-card rounded-2xl p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h3 className="text-base font-bold text-white">AES-256-GCM Encrypted Document Archive</h3>
                <p className="text-xs text-slate-400">Tamper-evident audit history with SHA-256 verification</p>
              </div>
              <div className="relative w-64">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                <input
                  type="text"
                  placeholder="Filter filename..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="w-full pl-9 pr-3 py-2 rounded-xl bg-[#080c1a] border border-slate-800 text-xs text-white focus:outline-none focus:border-cyan-400"
                />
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="text-slate-400 border-b border-slate-800 uppercase text-[10px] tracking-wider">
                    <th className="pb-3">Filename</th>
                    <th className="pb-3">SHA-256 Digest</th>
                    <th className="pb-3">Risk</th>
                    <th className="pb-3">Encryption</th>
                    <th className="pb-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {filteredHistory.map((item) => (
                    <tr key={item.id} className="hover:bg-slate-800/30">
                      <td className="py-3.5 font-semibold text-white">{item.filename}</td>
                      <td className="py-3.5 font-mono text-slate-400">{item.file_hash?.slice(0, 18)}...</td>
                      <td className="py-3.5">
                        <span
                          className="px-2.5 py-0.5 rounded-full text-[10px] font-bold"
                          style={{
                            backgroundColor: `${SEVERITY_COLORS[item.overall_severity]}20`,
                            color: SEVERITY_COLORS[item.overall_severity],
                          }}
                        >
                          {item.risk_score}/100 ({item.overall_severity})
                        </span>
                      </td>
                      <td className="py-3.5 text-emerald-400 font-mono text-[11px]">
                        {item.encryption_status || 'AES-256-GCM'}
                      </td>
                      <td className="py-3.5 text-right space-x-2">
                        <button
                          onClick={() => {
                            setSelectedScan(item);
                            setActiveTab('inspector');
                          }}
                          className="px-2.5 py-1 rounded-lg bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 text-[11px] cursor-pointer"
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
        )}

        {/* ==================== TAB 6: PRINTABLE AUDIT CERTIFICATE ==================== */}
        {activeTab === 'report' && (
          <div className="max-w-3xl mx-auto hud-card rounded-2xl p-8 space-y-6">
            <div className="flex items-center justify-between border-b border-slate-800 pb-5">
              <div>
                <span className="text-[10px] font-mono uppercase tracking-widest text-cyan-400">
                  SENTINEL AI COMPLIANCE AUTHORITY
                </span>
                <h3 className="text-xl font-black text-white mt-1">Security & Data Protection Audit Certificate</h3>
              </div>
              <button
                onClick={() => window.print()}
                className="no-print px-4 py-2 rounded-xl bg-gradient-to-r from-purple-600 to-cyan-600 text-white text-xs font-bold flex items-center gap-2 cursor-pointer"
              >
                <Printer className="w-4 h-4" /> Print / Save PDF
              </button>
            </div>

            {selectedScan ? (
              <div className="space-y-4 text-xs">
                <div className="grid grid-cols-2 gap-4 p-4 rounded-xl bg-[#070b18] border border-slate-800">
                  <div>
                    <span className="text-slate-400 block">Document Name</span>
                    <span className="font-bold text-white text-sm">{selectedScan.filename}</span>
                  </div>
                  <div>
                    <span className="text-slate-400 block">Risk Classification</span>
                    <span className="font-bold text-rose-400 text-sm">
                      {selectedScan.overall_severity} ({selectedScan.risk_score}/100)
                    </span>
                  </div>
                  <div className="col-span-2">
                    <span className="text-slate-400 block">SHA-256 Chain-of-Custody Digest</span>
                    <span className="font-mono text-cyan-300 break-all">{selectedScan.file_hash}</span>
                  </div>
                </div>
                <div className="p-4 rounded-xl bg-[#070b18] border border-slate-800">
                  <span className="text-slate-400 block mb-1">AI Risk Assessment Summary</span>
                  <p className="text-slate-200 leading-relaxed">{selectedScan.explanation}</p>
                </div>
              </div>
            ) : (
              <p className="text-xs text-slate-400">Select or scan a document to generate its audit certificate.</p>
            )}
          </div>
        )}
      </main>
    </div>
  );
}