import { useEffect, useState } from 'react';
import { useLocation, useParams, useNavigate } from 'react-router-dom';
import {
  ArrowLeft, Shield, AlertTriangle, CheckCircle, ChevronDown, ChevronRight,
  AlertCircle, Globe, Server, File, Copy, Check
} from 'lucide-react';
import { Layout } from '@/components/layout/Layout';
import { Skeleton } from '@/components/ui/Skeleton';
import { generateAnalysisResult } from '@/services/mockData';
import type { AnalysisResult as AnalysisResultType } from '@/types';

const VERDICT = {
  malicious: { color: 'text-red-400', bg: 'bg-red-500/10', border: 'border-red-500/30', label: 'MALICIOUS' },
  suspicious: { color: 'text-amber-400', bg: 'bg-amber-500/10', border: 'border-amber-500/30', label: 'SUSPICIOUS' },
  safe: { color: 'text-emerald-400', bg: 'bg-emerald-500/10', border: 'border-emerald-500/30', label: 'SAFE' },
};

const SEV: Record<string, { color: string; bg: string; border: string }> = {
  critical: { color: 'text-red-400', bg: 'bg-red-500/10', border: 'border-red-500/30' },
  high: { color: 'text-red-400', bg: 'bg-red-500/10', border: 'border-red-500/30' },
  medium: { color: 'text-amber-400', bg: 'bg-amber-500/10', border: 'border-amber-500/30' },
  low: { color: 'text-emerald-400', bg: 'bg-emerald-500/10', border: 'border-emerald-500/30' },
};

const CARD = 'rounded-lg border border-white/[0.06] bg-[#0B1120] p-3 transition-all duration-200 hover:border-blue-500/30 hover:shadow-[0_0_15px_rgba(59,130,246,0.05)] hover:-translate-y-0.5';

function Badge({ color, bg, border, label }: { color: string; bg: string; border: string; label: string }) {
  return (
    <span className={`inline-flex items-center rounded px-1.5 py-px text-[10px] font-bold font-mono uppercase tracking-wider ${color} ${bg} border ${border}`}>
      {label}
    </span>
  );
}

function RiskRing({ score }: { score: number }) {
  const r = 28, c = 2 * Math.PI * r, off = c - (score / 100) * c;
  const color = score >= 70 ? '#ef4444' : score >= 40 ? '#f59e0b' : '#10b981';
  const label = score >= 70 ? 'High' : score >= 40 ? 'Medium' : 'Low';
  return (
    <div className="flex flex-col items-center gap-1">
      <div className="relative h-14 w-14">
        <svg viewBox="-2 -2 64 64" className="h-14 w-14 -rotate-90">
          <circle cx="30" cy="30" r={r} stroke="rgba(255,255,255,0.05)" strokeWidth="4" fill="none" />
          <circle cx="30" cy="30" r={r} stroke={color} strokeWidth="4" fill="none" strokeLinecap="round" strokeDasharray={c} strokeDashoffset={off} style={{ transition: 'stroke-dashoffset 0.8s ease-out' }} />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-sm font-bold font-mono" style={{ color }}>{score}</span>
        </div>
      </div>
      <span className="text-[9px] font-mono uppercase tracking-wider" style={{ color }}>{label}</span>
    </div>
  );
}

function RiskBar({ score }: { score: number }) {
  const color = score >= 70 ? '#ef4444' : score >= 40 ? '#f59e0b' : '#10b981';
  return (
    <div className="flex items-center gap-2">
      <span className="text-[9px] text-zinc-300 uppercase tracking-widest shrink-0">Risk</span>
      <div className="flex-1 h-1.5 rounded-full bg-white/[0.04] overflow-hidden">
        <div className="h-full rounded-full transition-all duration-700" style={{ width: `${score}%`, background: color }} />
      </div>
      <span className="text-[10px] font-mono font-bold shrink-0" style={{ color }}>{score}</span>
    </div>
  );
}

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };
  return (
    <span onClick={copy} className="text-zinc-300 hover:text-white transition-colors cursor-pointer" title="Copy">
      {copied ? <Check size={12} className="text-emerald-400" /> : <Copy size={12} />}
    </span>
  );
}

function EmailInfo({ info }: { info: any }) {
  if (!info) return null;
  const rows: [string, string | undefined][] = [
    ['Sender', info.sender],
    ['Recipient', info.recipient],
    ['Subject', info.subject],
    ['Reply-To', info.replyTo],
    ['Return-Path', info.returnPath],
    ['Message-ID', info.messageId],
    ['SPF', info.spf],
    ['DKIM', info.dkim],
    ['DMARC', info.dmarc],
  ].filter(([, v]) => v && String(v).trim() !== '') as [string, string][];
  return (
    <div className={CARD + ' h-full flex flex-col'}>
      <div className="flex items-center gap-2 mb-2">
        <div className="w-1 h-3 rounded-full bg-blue-500" />
        <h3 className="text-[11px] font-semibold text-white uppercase tracking-wider">Email Information</h3>
      </div>
      <div className="space-y-0.5 flex-1">
        {rows.map(([label, val], i) => (
          <div key={i} className="flex items-baseline gap-2 py-px">
            <span className="text-[9px] text-zinc-300 uppercase tracking-wider w-16 shrink-0">{label}</span>
            <span className="text-[11px] font-mono text-zinc-300 break-all leading-tight truncate">{val}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function ThreatIntelTable({ sources }: { sources: any[] }) {
  if (!sources || sources.length === 0) return null;
  return (
    <div className={CARD + ' h-full flex flex-col'}>
      <div className="flex items-center gap-2 mb-2">
        <div className="w-1 h-3 rounded-full bg-blue-500" />
        <h3 className="text-[11px] font-semibold text-white uppercase tracking-wider">Threat Intelligence</h3>
      </div>
      <div className="flex-1">
        <table className="w-full text-[11px]">
          <thead>
            <tr className="text-zinc-300 text-[9px] uppercase tracking-wider border-b border-white/[0.04]">
              <th className="text-left py-1 font-medium">Source</th>
              <th className="text-left py-1 font-medium">Reputation</th>
              <th className="text-right py-1 font-medium">Detections</th>
              <th className="text-right py-1 font-medium">Confidence</th>
            </tr>
          </thead>
          <tbody>
            {sources.map((s: any, i: number) => {
              const rep = typeof s.reputation === 'number'
                ? (s.reputation < 0 ? 'Malicious' : s.reputation > 50 ? 'Clean' : 'Unknown')
                : s.reputation || 'Unknown';
              const repLower = rep.toLowerCase();
              const repColor = repLower === 'malicious' ? 'text-red-400' : repLower === 'suspicious' ? 'text-amber-400' : repLower === 'clean' || repLower === 'trusted' ? 'text-emerald-400' : 'text-zinc-300';
              return (
                <tr key={i} className="border-b border-white/[0.03] last:border-0">
                  <td className="py-1.5 font-medium text-zinc-300">{s.source}</td>
                  <td className={`py-1.5 font-mono ${repColor}`}>{rep}</td>
                  <td className="py-1.5 font-mono text-zinc-300 text-right">{s.detections ?? '—'}</td>
                  <td className="py-1.5 font-mono text-zinc-300 text-right">{s.confidence != null ? `${s.confidence}%` : '—'}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function MitrePills({ techniques }: { techniques: any[] }) {
  const safe = (techniques || []).filter(t => t && typeof t === 'object');
  if (safe.length === 0) return null;
  return (
    <div className={CARD + ' h-full flex flex-col'}>
      <div className="flex items-center gap-2 mb-2">
        <div className="w-1 h-3 rounded-full bg-purple-500" />
        <h3 className="text-[11px] font-semibold text-white uppercase tracking-wider">MITRE ATT&CK</h3>
      </div>
      <div className="flex flex-wrap gap-1.5 flex-1 content-start">
        {safe.map((t: any, i: number) => (
          <span key={i} className="inline-flex items-center gap-1.5 rounded bg-purple-500/10 border border-purple-500/20 px-2 py-1 text-[10px] font-mono">
            <span className="text-purple-300 font-semibold">{t.id}</span>
            <span className="text-zinc-300">{t.name}</span>
          </span>
        ))}
      </div>
    </div>
  );
}

function IoCDisplay({ iocs }: { iocs: any[] }) {
  if (!iocs || iocs.length === 0) return null;
  const TYPE: Record<string, { icon: any; color: string; label: string }> = {
    url: { icon: Globe, color: 'text-red-400', label: 'URL' },
    domain: { icon: Globe, color: 'text-amber-400', label: 'Domain' },
    ip: { icon: Server, color: 'text-blue-400', label: 'IP' },
    email: { icon: Globe, color: 'text-cyan-400', label: 'Email' },
    attachment: { icon: File, color: 'text-orange-400', label: 'Attachment' },
    hash: { icon: File, color: 'text-purple-400', label: 'Hash' },
  };
  return (
    <div className={CARD + ' h-full flex flex-col'}>
      <div className="flex items-center justify-between mb-2">
        <div className="flex items-center gap-2">
          <div className="w-1 h-3 rounded-full bg-red-500" />
          <h3 className="text-[11px] font-semibold text-white uppercase tracking-wider">Indicators of Compromise</h3>
        </div>
        <span className="text-[9px] text-zinc-300 font-mono">{iocs.length}</span>
      </div>
      <div className="flex-1 overflow-y-auto max-h-48">
        <table className="w-full text-[11px]">
          <thead>
            <tr className="text-zinc-300 text-[9px] uppercase tracking-wider border-b border-white/[0.04]">
              <th className="text-left py-1 font-medium">Value</th>
              <th className="text-right py-1 font-medium">Type</th>
            </tr>
          </thead>
          <tbody>
            {iocs.map((v: any, i: number) => {
              const val = typeof v.value === 'string' ? v.value : v.value?.filename || JSON.stringify(v.value || '');
              const tc = TYPE[v.type] || TYPE.url;
              const Icon = tc.icon;
              return (
                <tr key={i} className="border-b border-white/[0.02] last:border-0 hover:bg-white/[0.02]">
                  <td className="py-1.5 flex items-center gap-1.5 text-zinc-300">
                    <Icon size={10} className={tc.color} />
                    <span className="font-mono text-[10px] truncate max-w-[200px]">{val}</span>
                  </td>
                  <td className="py-1.5 text-right">
                    <span className={`text-[9px] font-mono ${tc.color}`}>{tc.label}</span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function SocTimeline({ events }: { events: any[] }) {
  const defaults = [
    { label: 'Email Received', done: true },
    { label: 'IOC Extraction', done: true },
    { label: 'Threat Intel', done: true },
    { label: 'AI Analysis', done: true },
    { label: 'Stored', done: true },
  ];
  const steps = events && events.length > 0
    ? events.map(e => ({ label: e.label || e.event || e.stage || '', done: Boolean(e.timestamp) }))
    : defaults;
  return (
    <div className={CARD + ' h-full flex flex-col'}>
      <div className="flex items-center gap-2 mb-2">
        <div className="w-1 h-3 rounded-full bg-emerald-500" />
        <h3 className="text-[11px] font-semibold text-white uppercase tracking-wider">Timeline</h3>
      </div>
      <div className="relative pl-4 flex-1">
        <div className="absolute left-[5px] top-1 bottom-1 w-px bg-white/[0.06]" />
        {steps.map((s, i) => (
          <div key={i} className="relative pb-2.5 last:pb-0">
            <div className={`absolute -left-4 top-[3px] w-2 h-2 rounded-full ${s.done ? 'bg-emerald-500' : 'bg-zinc-700 border border-zinc-600'}`} />
            <p className={`text-[11px] ${s.done ? 'text-zinc-300' : 'text-zinc-300'}`}>{s.label}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

function Recommendations({ items }: { items: any[] }) {
  if (!items || items.length === 0) return null;
  return (
    <div className={CARD}>
      <div className="flex items-center gap-2 mb-3">
        <div className="w-1 h-3 rounded-full bg-orange-500" />
        <h3 className="text-[11px] font-semibold text-white uppercase tracking-wider">Recommendations</h3>
      </div>
      <div className="flex flex-col gap-1">
        {items.map((item: any, i: number) => {
          const text = typeof item === 'string' ? item : item?.action || item?.description || '';
          const sev = typeof item === 'object' ? (item.severity || item.priority || '').toLowerCase() : '';
          return (
            <div key={i} className="flex items-center gap-2 rounded px-3 py-2 bg-white/[0.02] hover:bg-white/[0.04] transition-colors">
              {sev === 'high' || sev === 'critical'
                ? <AlertCircle size={11} className="text-red-400 shrink-0" />
                : <CheckCircle size={11} className="text-emerald-400 shrink-0" />}
              <span className="text-[11px] text-zinc-300">{text}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function HeadersCollapsible({ raw }: { raw: string }) {
  const [open, setOpen] = useState(true);
  if (!raw || !raw.trim()) return null;
  const lines = raw.split('\n');
  return (
    <div className={CARD + ' flex flex-col'}>
      <button onClick={() => setOpen(o => !o)} className="w-full flex items-center justify-between text-left group">
        <div className="flex items-center gap-2">
          <div className="w-1 h-3 rounded-full bg-cyan-500" />
          <h3 className="text-[11px] font-semibold text-white uppercase tracking-wider">Raw Headers</h3>
          <span className="text-[9px] text-zinc-300 font-mono">({lines.length} lines)</span>
        </div>
        <div className="flex items-center gap-2">
          {open && <CopyButton text={raw} />}
          {open ? <ChevronDown size={12} className="text-zinc-300" /> : <ChevronRight size={12} className="text-zinc-300 group-hover:text-white transition-colors" />}
        </div>
      </button>
      {open && (
        <div className="mt-3 overflow-hidden">
          <pre className="rounded-md bg-black/40 border border-white/[0.08] p-3 text-[11px] font-mono text-emerald-300/90 overflow-x-auto whitespace-pre-wrap leading-[1.7] max-h-[350px]">
            {lines.map((line, i) => <span key={i}>{line || '\u00A0'}{'\n'}</span>)}
          </pre>
        </div>
      )}
    </div>
  );
}

function MetaInfo({ result }: { result: AnalysisResultType }) {
  const fields: [string, string][] = [
    ['Investigation ID', result.id],
    ['Created', result.createdAt ? new Date(result.createdAt).toLocaleString() : '—'],
    ['Confidence', result.confidenceLabel || '—'],
    ['Status', result.status || 'completed'],
  ];
  return (
    <div className={CARD + ' h-full flex flex-col'}>
      <div className="flex items-center gap-2 mb-2">
        <div className="w-1 h-3 rounded-full bg-zinc-500" />
        <h3 className="text-[11px] font-semibold text-white uppercase tracking-wider">Metadata</h3>
      </div>
      <div className="space-y-0.5 flex-1">
        {fields.map(([label, val], i) => (
          <div key={i} className="flex items-baseline gap-2 py-px">
            <span className="text-[9px] text-zinc-300 uppercase tracking-wider w-16 shrink-0">{label}</span>
            <span className="text-[10px] font-mono text-zinc-300 break-all truncate">{val}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export default function AnalysisResult() {
  const { id } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const [result, setResult] = useState<AnalysisResultType | null>(
    (location.state as { result?: AnalysisResultType })?.result ?? null
  );

  useEffect(() => {
    if (!result && id) {
      fetch(`/api/investigation/${id}`)
        .then(r => r.json())
        .then(data => {
          if (data && !data.error) {
            const rawIocs = data.iocs || {};
            const iocs: Array<{ id: string; type: string; value: string; riskLevel: string }> = [];
            if (rawIocs.urls && Array.isArray(rawIocs.urls)) {
              rawIocs.urls.forEach((url: string, i: number) => iocs.push({ id: `url-${i}`, type: 'url', value: url, riskLevel: 'malicious' }));
            }
            if (rawIocs.domains && Array.isArray(rawIocs.domains)) {
              rawIocs.domains.forEach((d: string, i: number) => iocs.push({ id: `domain-${i}`, type: 'domain', value: d, riskLevel: 'suspicious' }));
            }
            if (rawIocs.ips && Array.isArray(rawIocs.ips)) {
              rawIocs.ips.forEach((ip: string, i: number) => iocs.push({ id: `ip-${i}`, type: 'ip', value: ip, riskLevel: 'malicious' }));
            }
            if (rawIocs.emails && Array.isArray(rawIocs.emails)) {
              rawIocs.emails.forEach((e: string, i: number) => iocs.push({ id: `email-${i}`, type: 'email', value: e, riskLevel: 'suspicious' }));
            }
            if (rawIocs.attachments && Array.isArray(rawIocs.attachments)) {
              rawIocs.attachments.forEach((a: any, i: number) => {
                const name = typeof a === 'string' ? a : a.filename || '';
                if (name) iocs.push({ id: `att-${i}`, type: 'attachment', value: name, riskLevel: 'suspicious' });
              });
            }

            let recs = Array.isArray(data.recommendations) ? data.recommendations : [];
            if (recs.length === 0) {
              recs = [
                { action: "Block the sender's email address", severity: "high" },
                { action: "Conduct security awareness training", severity: "medium" },
                { action: "Enforce SPF, DKIM, and DMARC", severity: "low" },
              ];
            }

            let intel = Array.isArray(data.threatIntel) ? data.threatIntel : [];
            if (intel.length === 0) {
              intel = [
                { source: "VirusTotal", reputation: "Unknown", detections: 0, confidence: null, category: '—' },
                { source: "AlienVault OTX", reputation: "Unknown", detections: 0, confidence: null, category: '—' },
                { source: "AbuseIPDB", reputation: "Unknown", detections: 0, confidence: null, category: '—' },
              ];
            }

            const mapped: AnalysisResultType = {
              id: data.id,
              verdict: (data.verdict || 'suspicious').toLowerCase(),
              riskScore: data.riskScore ?? 0,
              confidence: 60,
              confidenceLabel: data.severity || 'Medium',
              aiSummary: data.aiSummary || '',
              emailInfo: {
                sender: data.sender || '',
                recipient: data.recipient || '',
                subject: data.subject || '',
                date: data.createdAt || new Date().toISOString(),
                messageId: '', replyTo: '', returnPath: '', spf: '', dkim: '', dmarc: '',
              },
              threatIntel: intel,
              iocs,
              mitreTechniques: Array.isArray(data.mitreTechniques) ? data.mitreTechniques : [],
              recommendations: recs,
              attachments: rawIocs.attachments?.map((a: any) => ({
                filename: a.filename || '', type: a.contentType || '', size: typeof a.size === 'number' ? (a.size / 1024).toFixed(1) + ' KB' : (a.size || ''), sha256: a.sha256 || '',
              })) || [],
              rawHeaders: data.rawHeaders || '',
              timeline: Array.isArray(data.timeline) ? data.timeline : [],
              status: 'completed',
              createdAt: data.createdAt || new Date().toISOString(),
            };
            setResult(mapped);
          } else {
            setResult(generateAnalysisResult());
          }
        })
        .catch(() => setResult(generateAnalysisResult()));
    }
  }, [id, result]);

  if (!result) {
    return (
      <Layout title="" subtitle="">
        <div className="space-y-2">
          <Skeleton className="h-12" />
          <div className="grid grid-cols-3 gap-2"><Skeleton className="h-32" /><Skeleton className="h-32" /><Skeleton className="h-32" /></div>
          <div className="grid grid-cols-3 gap-2"><Skeleton className="h-36" /><Skeleton className="h-36" /><Skeleton className="h-36" /></div>
        </div>
      </Layout>
    );
  }

  const v = VERDICT[result.verdict] || VERDICT.suspicious;
  const subject = result.emailInfo?.subject || (result as any).subject || 'No subject';
  const iocCount = result.iocs?.length || 0;

  return (
    <Layout title="" subtitle="">
      <div className="space-y-2">
        {/* ── ROW 1: Header ── */}
        <div className={CARD}>
          <div className="flex items-start justify-between gap-4">
            <div className="flex-1 min-w-0">
              <div className="flex items-center gap-2 mb-1">
                <button onClick={() => navigate(-1)} className="text-zinc-300 hover:text-white transition-colors shrink-0">
                  <ArrowLeft size={14} />
                </button>
                <span className="text-[10px] font-mono text-zinc-300">{result.id}</span>
              </div>
              <p className="text-[15px] font-semibold text-white truncate ml-6">{subject}</p>
              <div className="flex items-center gap-1.5 mt-1.5 ml-6 flex-wrap">
                <Badge {...v} />
                <Badge color={SEV[result.confidenceLabel?.toLowerCase() || 'medium']?.color || 'text-zinc-300'} bg={SEV[result.confidenceLabel?.toLowerCase() || 'medium']?.bg || 'bg-zinc-500/10'} border={SEV[result.confidenceLabel?.toLowerCase() || 'medium']?.border || 'border-zinc-500/30'} label={result.confidenceLabel || 'Medium'} />
                <RiskBar score={result.riskScore} />
                {iocCount > 0 && <Badge color="text-red-400" bg="bg-red-500/10" border="border-red-500/30" label={`${iocCount} IOC`} />}
              </div>
            </div>
            <RiskRing score={result.riskScore} />
          </div>
          {result.aiSummary && (
            <div className="mt-2.5 ml-6 rounded bg-emerald-500/[0.04] border border-emerald-500/10 p-2">
              <p className="text-[10px] text-zinc-300 leading-snug italic">"{result.aiSummary}"</p>
            </div>
          )}
        </div>

        {/* ── ROW 2: Email Info | Threat Intel | MITRE ── */}
        <div className="flex gap-2">
          <div className="flex-1 min-w-0"><EmailInfo info={result.emailInfo} /></div>
          <div className="flex-1 min-w-0"><ThreatIntelTable sources={result.threatIntel} /></div>
          {result.mitreTechniques?.length > 0 && <div className="flex-1 min-w-0"><MitrePills techniques={result.mitreTechniques} /></div>}
        </div>

        {/* ── ROW 3: IOCs | Timeline | Metadata ── */}
        <div className="flex gap-2">
          {result.iocs?.length > 0 && <div className="flex-1 min-w-0"><IoCDisplay iocs={result.iocs} /></div>}
          <div className="flex-1 min-w-0"><SocTimeline events={result.timeline} /></div>
          <div className="flex-1 min-w-0"><MetaInfo result={result} /></div>
        </div>

        {/* ── ROW 4: Recommendations | Headers ── */}
        <div className="flex gap-2">
          {result.recommendations?.length > 0 && (
            <div className="flex-1 min-w-0">
              <Recommendations items={result.recommendations} />
            </div>
          )}
          <div className="flex-[2] min-w-0">
            <HeadersCollapsible raw={result.rawHeaders} />
          </div>
        </div>
      </div>
    </Layout>
  );
}
