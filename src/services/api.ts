import axios from 'axios';
import type { AnalysisResult, AppSettings, DashboardStats, Verdict } from '@/types';
import { generateAnalysisResult, generateDashboardStats } from './mockData';

const SETTINGS_KEY = 'phishscope:settings';

// USE_MOCK controls whether the app calls the real n8n webhook or returns
// generated mock data. Flip this to false (or connect a real backend from
// the Settings page) once your n8n workflow is reachable.
export const USE_MOCK = false;

export const DEFAULT_SETTINGS: AppSettings = {
  backendUrl: '',
  webhookEndpoint: '/n8n/webhook/phishing-analysis',
  apiTimeoutMs: 30000,
  theme: 'dark',
};

export function getSettings(): AppSettings {
  try {
    const raw = sessionStorage.getItem(SETTINGS_KEY);
    if (!raw) return DEFAULT_SETTINGS;
    return { ...DEFAULT_SETTINGS, ...JSON.parse(raw) };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

export function saveSettings(settings: AppSettings) {
  sessionStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
}

function client() {
  const settings = getSettings();
  return axios.create({
    baseURL: settings.backendUrl,
    timeout: settings.apiTimeoutMs,
  });
}

/**
 * Uploads a .eml file to the n8n webhook and returns the parsed analysis result.
 * Falls back to generated mock data when USE_MOCK is true, simulating upload
 * progress so the UI can be built/demoed without a live backend.
 */
export async function analyzeEmail(
  file: File,
  onProgress?: (percent: number) => void
): Promise<AnalysisResult> {
  if (USE_MOCK) {
    return mockAnalyzeEmail(file, onProgress);
  }

  const settings = getSettings();
  const formData = new FormData();
  formData.append('email', file);

  const response = await client().post(
    settings.webhookEndpoint,
    formData,
    {
      headers: { 'Content-Type': 'multipart/form-data' },
      onUploadProgress: (evt) => {
        if (onProgress && evt.total) {
          onProgress(Math.round((evt.loaded / evt.total) * 100));
        }
      },
    }
  );

  // n8n may wrap the response in an array or { json: ... } — unwrap it
  let data = response.data;
  console.log('Raw webhook response:', JSON.stringify(data, null, 2));

  // Unwrap array: [{ json: {...} }]
  if (Array.isArray(data) && data.length > 0) {
    data = data[0];
  }
  // Unwrap { json: {...} } — may be double-wrapped
  while (data && typeof data === 'object' && data.json && typeof data.json === 'object') {
    data = data.json;
  }

  const d: any = data || {};
  console.log('Unwrapped webhook data:', JSON.stringify(d, null, 2));

  // --- emailInfo ---
  // n8n sends: sender_email, recipient_email, subject, reply_to, return_path, message_id, created_at
  // Also check nested emailInfo/email_info objects
  const ei = d.emailInfo || d.email_info || d.email || {};
  const emailInfo = {
    sender: ei.sender || ei.from || d.sender_email || d.sender || d.from || '',
    recipient: ei.recipient || ei.to || d.recipient_email || d.recipient || d.to || '',
    subject: ei.subject || d.subject || '',
    replyTo: ei.replyTo || ei.reply_to || d.reply_to || d.replyTo || '',
    returnPath: ei.returnPath || ei.return_path || d.return_path || d.returnPath || '',
    date: ei.date || d.date || d.created_at || d.createdAt || new Date().toISOString(),
    messageId: ei.messageId || ei.message_id || d.message_id || d.messageId || '',
    spf: ei.spf || d.spf || '',
    dkim: ei.dkim || d.dkim || '',
    dmarc: ei.dmarc || d.dmarc || '',
  };

  // --- rawHeaders ---
  const rawHeaders = d.rawHeaders || d.raw_headers || '';

  // --- iocs ---
  let iocs: any[] = [];
  const rawIocs = d.iocs || {};
  if (Array.isArray(rawIocs)) {
    iocs = rawIocs;
  } else if (typeof rawIocs === 'object') {
    let id = 1;
    const add = (type: string, val: string, risk: string, ctx: string) => {
      if (val) iocs.push({ id: 'ioc-' + id++, type, value: val, riskLevel: risk, context: ctx });
    };
    (rawIocs.urls || []).forEach((u: string) => add('url', u, 'malicious', 'Extracted from email'));
    (rawIocs.domains || []).forEach((d: string) => add('domain', d, 'suspicious', 'Domain found in email'));
    (rawIocs.ips || []).forEach((ip: string) => add('ip', ip, 'suspicious', 'IP address found in email'));
    (rawIocs.sha256 || rawIocs.hashes || []).forEach((h: string) => add('hash', h, 'malicious', 'Hash'));
    (rawIocs.filenames || rawIocs.attachments || []).forEach((f: string) => add('attachment', f, 'malicious', 'Attachment'));
    (rawIocs.emails || []).forEach((e: string) => add('email', e, 'suspicious', 'Email address found'));
  }

  // --- attachments ---
  let attachments: any[] = [];
  const rawAtts = d.attachments || [];
  if (Array.isArray(rawAtts)) {
    attachments = rawAtts.map((a: any) => ({
      filename: a.filename || a.name || '',
      type: a.contentType || a.type || '',
      size: typeof a.size === 'number' ? (a.size / 1024).toFixed(1) + ' KB' : (a.size || ''),
      sha256: a.sha256 || '',
    }));
  }

  // --- threatIntel ---
  let threatIntel: any[] = [];
  const rawTi = d.threatIntel || d.threat_intel || [];
  if (Array.isArray(rawTi)) {
    threatIntel = rawTi.map((t: any) => ({
      source: t.source || 'Unknown',
      detections: t.detections ?? t.detectionCount ?? t.detection_count ?? 0,
      totalEngines: t.totalEngines ?? t.total_engines ?? undefined,
      reputation: t.reputation ?? 'Unknown',
      confidence: t.confidence ?? 0,
      category: t.category ?? t.threatCategory ?? t.threat_category ?? '—',
      checked: t.checked || undefined,
      pulseCount: t.pulseCount ?? t.pulse_count ?? undefined,
      abuseConfidenceScore: t.abuseConfidenceScore ?? t.abuse_confidence_score ?? undefined,
      error: t.error || undefined,
    }));
  }

  // --- mitreTechniques ---
  let mitreTechniques: any[] = [];
  const rawMitre = d.mitreTechniques || d.mitre_techniques || d.mitre || [];
  if (Array.isArray(rawMitre)) {
    mitreTechniques = rawMitre;
  } else if (typeof rawMitre === 'string') {
    try { mitreTechniques = JSON.parse(rawMitre); } catch(e) {}
  }

  // --- recommendations ---
  let recommendations: any[] = d.recommendations || d.recommended_actions || [];
  if (typeof recommendations === 'string') {
    try { recommendations = JSON.parse(recommendations); } catch(e) { recommendations = []; }
  }
  if (!Array.isArray(recommendations)) recommendations = [];
  recommendations = recommendations.map((r: any) => {
    if (typeof r === 'string') return { action: r, priority: 'Medium', category: 'general' };
    return r;
  });

  // --- timeline ---
  let timeline: any[] = d.timeline || [];
  if (!Array.isArray(timeline)) timeline = [];
  timeline = timeline.map((t: any) => ({
    stage: t.stage || t.event || '',
    label: t.label || t.event || t.stage || '',
    timestamp: t.timestamp || null,
    durationMs: t.durationMs || t.duration_ms || undefined,
  }));

  const confidenceRaw = d.confidence_label || d.confidence;
  let confidenceNum: number;
  let confidenceLabel: string;
  if (typeof confidenceRaw === 'number') {
    confidenceNum = confidenceRaw;
    confidenceLabel = d.confidence_label || (confidenceRaw >= 80 ? 'High' : confidenceRaw >= 50 ? 'Medium' : 'Low');
  } else {
    confidenceLabel = String(confidenceRaw || 'Medium');
    confidenceNum = confidenceLabel === 'High' ? 85 : confidenceLabel === 'Low' ? 30 : 60;
  }

  const rawVerdict = (d.verdict || 'suspicious').toLowerCase();
  const verdictDisplay = rawVerdict.charAt(0).toUpperCase() + rawVerdict.slice(1);

  const normalized = {
    id: d.id || d.investigation_id || 'INV-' + Date.now(),
    verdict: rawVerdict as Verdict,
    riskScore: Number(d.riskScore ?? d.risk_score) || 0,
    confidence: confidenceNum,
    confidenceLabel,
    aiSummary: d.aiSummary || d.ai_summary || d.summary || d.executive_summary || d.reasoning || 'Analysis complete. Manual review recommended.',
    emailInfo,
    threatIntel,
    iocs,
    mitreTechniques,
    recommendations,
    attachments,
    rawHeaders,
    timeline,
    status: d.status || 'completed',
    createdAt: d.createdAt || d.created_at || new Date().toISOString(),
  };

  console.log('Normalized analysis result:', JSON.stringify(normalized, null, 2));

  return normalized as AnalysisResult;
}

function mockAnalyzeEmail(
  file: File,
  onProgress?: (percent: number) => void
): Promise<AnalysisResult> {
  return new Promise((resolve) => {
    let progress = 0;
    const interval = setInterval(() => {
      progress = Math.min(100, progress + Math.random() * 18 + 6);
      onProgress?.(Math.round(progress));
      if (progress >= 100) {
        clearInterval(interval);
        setTimeout(() => resolve(generateAnalysisResult(file.name)), 500);
      }
    }, 220);
  });
}

export async function fetchDashboardStats(): Promise<DashboardStats> {
  try {
    const settings = getSettings();
    const base = settings.backendUrl || '';

    const [statsRes, recentRes, verdictsRes, riskDistRes, mitreRes, iocRes] = await Promise.all([
      fetch(`${base}/api/dashboard/stats`),
      fetch(`${base}/api/dashboard/recent`),
      fetch(`${base}/api/dashboard/verdicts`),
      fetch(`${base}/api/dashboard/risk-distribution`),
      fetch(`${base}/api/dashboard/mitre-frequency`),
      fetch(`${base}/api/dashboard/ioc-stats`),
    ]);

    const stats = await statsRes.json();
    const recent = await recentRes.json();
    const verdicts = await verdictsRes.json();
    const riskDist = await riskDistRes.json();
    const mitreFreq = await mitreRes.json();
    const iocStats = await iocRes.json();

    return {
      totalInvestigations: stats.totalInvestigations || 0,
      malicious: stats.malicious || 0,
      suspicious: stats.suspicious || 0,
      safe: stats.safe || 0,
      averageRiskScore: stats.averageRiskScore || 0,
      riskDistribution: riskDist.map((r: any) => ({ bucket: r.bucket, count: r.count })),
      verdictBreakdown: verdicts.map((v: any) => ({ verdict: v.verdict, count: v.count })),
      mitreFrequency: mitreFreq.map((m: any) => ({ techniqueId: m.techniqueId, techniqueName: m.techniqueName, count: m.count })),
      iocStats: iocStats.map((i: any) => ({ type: i.type, count: i.count })),
      recent: recent.map((r: any) => ({
        id: r.id,
        date: r.date,
        subject: r.subject,
        sender: r.sender,
        verdict: r.verdict,
        riskScore: r.riskScore,
        status: r.status,
      })),
    };
  } catch {
    return generateDashboardStats();
  }
}
