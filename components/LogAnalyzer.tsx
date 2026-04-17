
import React, { useState } from 'react';
import { AnalysisResult, ThreatLevel } from '../types';
import { Loader2, ShieldAlert, CheckCircle, AlertTriangle, Terminal, Play } from 'lucide-react';

const MOCK_URLS = `
https://my.troy.edu/login `;

const API_BASE_URL = (import.meta as any).env?.VITE_BACKEND_URL || 'http://localhost:5000';

type ZapReportFinding = {
  type?: string;
  detail?: string;
  solution?: string;
  severity?: string;
};

type ZapReport = {
  target: string;
  total: number;
  counts: {
    Critical?: number;
    High?: number;
    Medium?: number;
    Low?: number;
    Info?: number;
  };
  findings: ZapReportFinding[];
};

type ZapStatus = {
  stage: string;
  progress: number;
  log: string[];
  error?: string | null;
  report_ready?: boolean;
};

type ZapVersionResponse = {
  status: 'connected' | 'error';
  zap_version?: string | null;
  changed?: boolean;
};

const stageLabel: Record<string, string> = {
  queued: 'Queued',
  starting: 'Starting scanner',
  spidering: 'Spidering target',
  ajax_spidering: 'Running AJAX spider',
  passive: 'Passive analysis',
  active: 'Active scanning',
  done: 'Done',
  cancelled: 'Cancelled',
  error: 'Error',
};

const normalizeSeverity = (value?: string): ThreatLevel => {
  const normalized = (value || 'LOW').toUpperCase();
  if (normalized === 'CRITICAL') return ThreatLevel.CRITICAL;
  if (normalized === 'HIGH') return ThreatLevel.HIGH;
  if (normalized === 'MEDIUM') return ThreatLevel.MEDIUM;
  return ThreatLevel.LOW;
};

const calculateScore = (counts: ZapReport['counts']) => {
  const weightedRisk =
    (counts.Critical || 0) * 30 +
    (counts.High || 0) * 12 +
    (counts.Medium || 0) * 4 +
    (counts.Low || 0) * 1 +
    (counts.Info || 0) * 0.2;
  return Math.max(0, Math.min(100, Math.round(100 - weightedRisk / 4)));
};

const toAnalysisResult = (report: ZapReport): AnalysisResult => {
  const threats = (report.findings || []).slice(0, 20).map((finding) => ({
    type: finding.type || 'Uncategorized Finding',
    description: finding.detail || 'No details provided by scanner.',
    mitigation: finding.solution || 'Review the generated ZAP HTML report for remediation guidance.',
    severity: normalizeSeverity(finding.severity),
  }));

  const highRiskCount = (report.counts.Critical || 0) + (report.counts.High || 0);
  const headerIssues = (report.findings || []).filter(
    (f) => (f.type || '').toLowerCase().includes('header')
  ).length;

  const complianceStatus: AnalysisResult['complianceStatus'] = [
    {
      standard: 'OWASP ZAP Baseline',
      status: highRiskCount > 0 ? 'FAIL' : threats.length > 0 ? 'WARNING' : 'PASS',
      notes: `${highRiskCount} high/critical finding(s), ${report.total} total finding(s).`,
    },
    {
      standard: 'Security Headers Hygiene',
      status: headerIssues > 2 ? 'FAIL' : headerIssues > 0 ? 'WARNING' : 'PASS',
      notes: `${headerIssues} header-related issue(s) detected.`,
    },
  ];

  return {
    summary: `ZAP completed against ${report.target} with ${report.total} total finding(s).`,
    score: calculateScore(report.counts || {}),
    threatsIdentified: threats,
    complianceStatus,
  };
};

const LogAnalyzer: React.FC = () => {
  const [logs, setLogs] = useState('');
  const [loading, setLoading] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [scanProgress, setScanProgress] = useState(0);
  const [scanStage, setScanStage] = useState('idle');
  const [scanLog, setScanLog] = useState<string[]>([]);

  const fetchStatus = async (): Promise<ZapStatus> => {
    const response = await fetch(`${API_BASE_URL}/api/status`);
    if (!response.ok) throw new Error('Could not read scan status from backend.');
    return response.json();
  };

  const checkZapHealth = async () => {
    const response = await fetch(`${API_BASE_URL}/api/zap/version`);
    if (!response.ok) {
      throw new Error('Scanner backend is not reachable at all.');
    }

    const payload: ZapVersionResponse = await response.json();
    if (payload.status !== 'connected') {
      throw new Error(
        'Scanner backend is up, but ZAP is not connected. Start Docker services with "docker-compose up --build" and retry.'
      );
    }
  };

  const waitForScanCompletion = async () => {
    const terminalStages = new Set(['done', 'error', 'cancelled']);
    while (true) {
      const status = await fetchStatus();
      setScanStage(status.stage || 'idle');
      setScanProgress(status.progress || 0);
      setScanLog(status.log || []);

      if (terminalStages.has(status.stage)) {
        if (status.stage === 'error') {
          throw new Error(status.error || 'Scanner reported an error.');
        }
        if (status.stage === 'cancelled') {
          throw new Error('Scan was cancelled.');
        }
        return status;
      }

      await new Promise((resolve) => setTimeout(resolve, 2500));
    }
  };

  const fetchReport = async (): Promise<ZapReport> => {
    const response = await fetch(`${API_BASE_URL}/api/report/json`);
    if (!response.ok) {
      throw new Error('Scan finished but report JSON was not available.');
    }
    return response.json();
  };

  const handleStopScan = async () => {
    if (!loading || stopping) return;
    setStopping(true);
    try {
      const response = await fetch(`${API_BASE_URL}/api/scan/stop`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      });

      if (!response.ok) {
        const errorData = await response.json().catch(() => ({ message: 'Failed to request scan stop.' }));
        throw new Error(errorData.error || errorData.message || 'Failed to request scan stop.');
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to request scan stop.';
      alert(message);
    } finally {
      setStopping(false);
    }
  };

  const handleAnalyze = async () => {
    if (!logs.trim()) return;

    const targetUrl = logs
      .split('\n')
      .map((line) => line.trim())
      .find((line) => line.length > 0);

    if (!targetUrl) {
      alert('Please provide a valid target URL.');
      return;
    }

    setLoading(true);
    setResult(null);
    setScanProgress(0);
    setScanStage('queued');
    setScanLog([]);

    try {
      await checkZapHealth();

      const startResponse = await fetch(`${API_BASE_URL}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target_url: targetUrl,
          scan_mode: 'major',
          scan_strength: 'LOW',
          run_ajax: false,
        }),
      });

      if (!startResponse.ok) {
        const errorData = await startResponse.json().catch(() => ({ error: 'Failed to start scan.' }));
        throw new Error(errorData.error || 'Failed to start scan.');
      }

      // await waitForScanCompletion();
      // const report = await fetchReport();

      const fetchReportWithRetry = async (retries = 5) => {
      let delay = 500;

      for (let i = 0; i < retries; i++) {
        try {
          return await fetchReport();
        } catch (e) {
          if (i === retries - 1) throw e;
          await new Promise(r => setTimeout(r, delay));
          delay *= 2;
        }
        }
      };


      const finalStatus = await waitForScanCompletion();

      // if (!finalStatus.report_ready) {
      //   throw new Error("Report not ready yet");
      // }

      const report = await fetchReportWithRetry();
      setResult(toAnalysisResult(report!));
    } catch (err) {
      console.error(err);
      const message = err instanceof Error ? err.message : 'Analysis failed. Please check the scanner service.';
      if (message !== 'Scan was cancelled.') {
        alert(message);
      }
    } finally {
      setLoading(false);
      setStopping(false);
    }
  };

  const getSeverityColor = (severity: ThreatLevel) => {
    switch (severity) {
      case ThreatLevel.CRITICAL: return 'text-rose-500 bg-rose-500/10 border-rose-500/20';
      case ThreatLevel.HIGH: return 'text-orange-500 bg-orange-500/10 border-orange-500/20';
      case ThreatLevel.MEDIUM: return 'text-yellow-500 bg-yellow-500/10 border-yellow-500/20';
      default: return 'text-blue-500 bg-blue-500/10 border-blue-500/20';
    }
  };

  return (
    <div className="space-y-6 animate-in fade-in slide-in-from-bottom-4 duration-500 ml-64 pt-16">
      <header>
        <h2 className="text-3xl font-bold text-white mb-2">API Analyzer</h2>
        {/* <p className="text-slate-400">Url and api analysis </p> */}
      </header>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
        <div className="bg-slate-800 p-6 rounded-2xl border border-slate-700 cyber-border">
          <div className="flex justify-between items-center mb-4">
            <h3 className="text-lg font-bold text-white flex items-center gap-2">
              <Terminal className="w-5 h-5 text-emerald-500" />
              API Analysis Section 
            </h3>
            <div className="flex gap-2">
              <button 
                onClick={() => setLogs(MOCK_URLS)}
                className="text-xs px-3 py-1 bg-slate-800 text-slate-300 rounded hover:bg-slate-700 transition-colors"
              >
                Mock API
              </button>
              <button 
                onClick={() => setLogs('')}
                className="text-xs px-3 py-1 bg-slate-800 text-slate-300 rounded hover:bg-slate-700 transition-colors"
              >
                Clear
              </button>
            </div>
          </div>
          <textarea
            value={logs}
            onChange={(e) => setLogs(e.target.value)}
            placeholder="Paste API endpoint here..."
            className="w-full h-96 bg-slate-950 border border-slate-800 rounded-xl p-4 text-slate-300 mono text-sm focus:ring-1 focus:ring-emerald-500 focus:border-emerald-500 outline-none transition-all resize-none"
          />
          <div className="mt-4 grid grid-cols-1 sm:grid-cols-2 gap-2">
            <button
              onClick={handleAnalyze}
              disabled={loading || !logs.trim()}
              className="w-full bg-emerald-600 hover:bg-emerald-500 disabled:bg-slate-800 disabled:text-slate-500 text-white font-bold py-3 rounded-xl flex items-center justify-center gap-2 transition-all"
            >
              {loading ? (
                <>
                  <Loader2 className="w-5 h-5 animate-spin" />
                  {`Running ZAP scan (${scanProgress}%)`}
                </>
              ) : (
                <>
                  <Play className="w-5 h-5" />
                  Run Analysis
                </>
              )}
            </button>
            <button
              onClick={handleStopScan}
              disabled={!loading || stopping}
              className="w-full bg-rose-700 hover:bg-rose-600 disabled:bg-slate-800 disabled:text-slate-500 text-white font-bold py-3 rounded-xl flex items-center justify-center gap-2 transition-all"
            >
              {stopping ? 'Stopping...' : 'Stop Scan'}
            </button>
          </div>
        </div>

        <div className="space-y-6">
          {!result && !loading && (
            <div className="bg-slate-900/50 border border-dashed border-slate-800 rounded-2xl p-12 flex flex-col items-center justify-center text-center ">
              <div className="bg-slate-800/50 p-4 rounded-full mb-4">
                <ShieldAlert className="w-12 h-12 text-slate-600" />
              </div>
              <h4 className="text-slate-400 font-medium">Ready for Scan</h4>
              <p className="text-slate-500 text-sm max-w-xs mt-2">
                Input API endpoints to the left to begin automated threat hunting and compliance mapping.
              </p>
            </div>
          )}

          {loading && (
            <div className="bg-slate-900 border border-slate-800 rounded-2xl p-8 space-y-6">
              <div className="rounded-xl border border-slate-800 bg-slate-950 p-4">
                <p className="text-xs text-slate-500 uppercase tracking-wide mb-1">Scan Stage</p>
                <p className="text-sm text-emerald-400 font-semibold">{stageLabel[scanStage] || scanStage}</p>
                <div className="mt-3 h-2 bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-emerald-500 transition-all"
                    style={{ width: `${Math.max(5, Math.min(100, scanProgress))}%` }}
                  />
                </div>
              </div>

              {scanLog.length > 0 && (
                <div className="rounded-xl border border-slate-800 bg-slate-950 p-4 max-h-44 overflow-y-auto">
                  <p className="text-xs text-slate-500 uppercase tracking-wide mb-2">Latest Scanner Logs</p>
                  <div className="space-y-1">
                    {scanLog.slice(-5).map((entry, idx) => (
                      <p key={`${entry}-${idx}`} className="text-xs text-slate-300">{entry}</p>
                    ))}
                  </div>
                </div>
              )}

              <div className="space-y-4">
                <div className="h-4 w-3/4 bg-slate-800 rounded animate-pulse" />
                <div className="h-4 w-1/2 bg-slate-800 rounded animate-pulse" />
                <div className="h-4 w-5/6 bg-slate-800 rounded animate-pulse" />
              </div>
              <div className="pt-6 grid grid-cols-2 gap-4">
                <div className="h-20 bg-slate-800 rounded animate-pulse" />
                <div className="h-20 bg-slate-800 rounded animate-pulse" />
              </div>
            </div>
          )}

          {result && (
            <div className="space-y-6 animate-in fade-in zoom-in-95 duration-300">
              <div className="bg-slate-900 p-6 rounded-2xl border border-slate-900 cyber-border">
                <div className="flex justify-between items-start mb-4">
                  <div>
                    <h3 className="text-lg font-bold text-white mb-1">Analysis Summary</h3>
                    <p className="text-slate-400 text-sm">{result.summary}</p>
                  </div>
                  <div className="bg-slate-800 p-4 rounded-2xl flex flex-col items-center border border-slate-700 min-w-[100px]">
                    <span className="text-xs text-slate-500 font-bold uppercase">Risk Score</span>
                    <span className={`text-2xl font-black ${result.score > 70 ? 'text-rose-500' : result.score > 40 ? 'text-orange-500' : 'text-emerald-500'}`}>
                      {result.score}/100
                    </span>
                  </div>
                </div>

                <div className="space-y-4">
                  <h4 className="text-xs font-bold text-slate-500 uppercase tracking-widest mt-6">Threats Identified</h4>
                  {result.threatsIdentified.map((threat, idx) => (
                    <div key={idx} className={`p-4 rounded-xl border ${getSeverityColor(threat.severity as ThreatLevel)} transition-all hover:scale-[1.01]`}>
                      <div className="flex justify-between items-start mb-2">
                        <h5 className="font-bold text-sm flex items-center gap-2">
                          <AlertTriangle className="w-4 h-4" />
                          {threat.type}
                        </h5>
                        <span className="text-[10px] font-bold px-2 py-0.5 rounded uppercase border border-current">
                          {threat.severity}
                        </span>
                      </div>
                      <p className="text-xs opacity-80 mb-3">{threat.description}</p>
                      <div className="bg-slate-950/50 p-2 rounded border border-white/5">
                        <p className="text-[10px] font-bold text-slate-400 uppercase mb-1">Mitigation Strategy</p>
                        <p className="text-xs italic text-slate-300">{threat.mitigation}</p>
                      </div>
                    </div>
                  ))}
                </div>

                {result.complianceStatus && (
                   <div className="mt-8 space-y-4">
                    <h4 className="text-xs font-bold text-slate-500 uppercase tracking-widest">Compliance Status</h4>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      {result.complianceStatus.map((comp, idx) => (
                        <div key={idx} className="bg-slate-950 p-3 rounded-xl border border-slate-800 flex items-center justify-between">
                          <div>
                            <p className="text-xs font-bold text-slate-200">{comp.standard}</p>
                            <p className="text-[10px] text-slate-500 line-clamp-1">{comp.notes}</p>
                          </div>
                          {comp.status === 'PASS' ? (
                            <CheckCircle className="w-4 h-4 text-emerald-500" />
                          ) : (
                            <AlertTriangle className={`w-4 h-4 ${comp.status === 'FAIL' ? 'text-rose-500' : 'text-yellow-500'}`} />
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default LogAnalyzer;
