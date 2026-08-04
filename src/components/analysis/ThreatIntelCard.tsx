import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/Card';
import type { ThreatIntelSource } from '@/types';

const LOGOS: Record<string, string> = {
  VirusTotal: 'VT',
  VT: 'VT',
  AbuseIPDB: 'AIP',
  AIP: 'AIP',
  'AlienVault OTX': 'OTX',
  OTX: 'OTX',
};

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="text-[10px] text-zinc-500 uppercase tracking-widest font-medium">{label}</p>
      <p className="text-sm font-semibold text-white font-mono mt-0.5">{value || '—'}</p>
    </div>
  );
}

function detections(s: ThreatIntelSource): string {
  if (s.error) return '—';
  if (s.totalEngines) return `${s.detectionCount ?? 0}/${s.totalEngines}`;
  if (s.source === 'OTX' && s.pulseCount != null) return `${s.pulseCount} pulses`;
  return `${s.detectionCount ?? 0}`;
}

export function ThreatIntelGrid({ sources }: { sources: ThreatIntelSource[] }) {
  if (!sources || sources.length === 0) return null;

  return (
    <Card>
      <CardHeader><CardTitle>Threat Intelligence</CardTitle></CardHeader>
      <CardContent className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        {sources.map((s) => (
          <div key={s.source} className="rounded-lg border border-white/[0.06] bg-white/[0.02] p-4">
            <div className="flex items-center gap-2 mb-3">
              <span className="text-[10px] font-bold text-emerald-400 bg-emerald-500/10 rounded px-2 py-0.5 font-mono">{LOGOS[s.source] || 'N/A'}</span>
              <p className="text-sm font-semibold text-white">{s.source}</p>
            </div>
            {s.error ? (
              <p className="text-xs text-red-400/80 font-mono">{s.error}</p>
            ) : (
              <div className="grid grid-cols-2 gap-y-3">
                <Metric label="Detections" value={detections(s)} />
                <Metric label="Reputation" value={typeof s.reputation === 'string' ? s.reputation : `${s.reputation}`} />
                <Metric label="Confidence" value={s.confidence ? `${s.confidence}%` : '—'} />
                <Metric label="Category" value={s.threatCategory || '—'} />
              </div>
            )}
            {s.checked && (
              <p className="mt-3 text-[10px] font-mono text-zinc-600 truncate" title={s.checked}>{s.checked}</p>
            )}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
