import { useEffect, useState } from 'react';

interface ThreatSource {
  source: string;
  reputation: string;
  detections: number;
  confidence: number;
  category: string;
}

interface AggregatedSource {
  source: string;
  short: string;
  avgConfidence: number;
  totalDetections: number;
  reputation: string;
  count: number;
}

const SHORT: Record<string, string> = {
  VirusTotal: 'VT', VT: 'VT',
  'AlienVault OTX': 'OTX', OTX: 'OTX',
  AbuseIPDB: 'AIP', AIP: 'AIP',
};

function repColor(rep: string) {
  const r = (rep || '').toLowerCase();
  if (r === 'malicious' || r === 'suspicious') return 'text-red-400';
  if (r === 'clean' || r === 'trusted') return 'text-emerald-400';
  if (r === 'neutral') return 'text-sky-400';
  return 'text-zinc-300';
}

function repBg(rep: string) {
  const r = (rep || '').toLowerCase();
  if (r === 'malicious' || r === 'suspicious') return 'bg-red-500/10';
  if (r === 'clean' || r === 'trusted') return 'bg-emerald-500/10';
  if (r === 'neutral') return 'bg-sky-500/10';
  return 'bg-zinc-500/10';
}

// Reputation severity for aggregation — worst case seen wins (SOC-relevant).
const REP_RANK: Record<string, number> = {
  Malicious: 4,
  Suspicious: 3,
  Trusted: 2,
  Clean: 2,
  Neutral: 2, // checked & found nothing — more informative than Unknown
  Unknown: 1,
};

function worseRep(a: string, b: string): string {
  if (!a) return b || 'Unknown';
  if (!b) return a;
  return (REP_RANK[b] || 0) > (REP_RANK[a] || 0) ? b : a;
}

function aggregate(investigations: any[]): AggregatedSource[] {
  const map: Record<string, { conf: number; det: number; count: number; rep: string }> = {};

  for (const inv of investigations) {
    const intel = inv.threatIntel || inv.threat_intel || [];
    for (const s of intel) {
      const key = s.source;
      if (!map[key]) map[key] = { conf: 0, det: 0, count: 0, rep: '' };
      map[key].conf += Number(s.confidence) || 0;
      map[key].det += Number(s.detections) || 0;
      map[key].count += 1;
      map[key].rep = worseRep(map[key].rep, String(s.reputation || 'Unknown'));
    }
  }

  return Object.entries(map).map(([source, v]) => ({
    source,
    short: SHORT[source] || source.slice(0, 3).toUpperCase(),
    avgConfidence: v.count > 0 ? Math.round(v.conf / v.count) : 0,
    totalDetections: v.det,
    reputation: v.rep || 'Unknown',
    count: v.count,
  }));
}

export function ThreatIntelSummary() {
  const [data, setData] = useState<AggregatedSource[]>([]);

  useEffect(() => {
    fetch('/api/dashboard/recent')
      .then(r => r.json())
      .then((rows: any[]) => {
        if (!Array.isArray(rows) || rows.length === 0) return;
        const ids = rows.slice(0, 20).map(r => r.id);
        return Promise.all(ids.map(id => fetch(`/api/investigation/${id}`).then(r => r.json()).catch(() => null)));
      })
      .then(results => {
        if (!results) return;
        const valid = results.filter(r => r && !r.error);
        if (valid.length > 0) setData(aggregate(valid));
      })
      .catch(() => {});
  }, []);

  if (data.length === 0) {
    return (
      <div className="rounded-lg border border-white/[0.04] bg-[#0B1120] flex flex-col h-full">
        <div className="p-5">
          <h3 className="text-[11px] font-bold text-white uppercase tracking-wider">Threat Intelligence Summary</h3>
        </div>
        <div className="flex-1 flex items-center justify-center">
          <p className="text-xs text-zinc-400">No threat intel data yet</p>
        </div>
      </div>
    );
  }

  return (
    <div className="rounded-lg border border-white/[0.04] bg-[#0B1120] flex flex-col h-full">
      <div className="p-5">
        <h3 className="text-[11px] font-bold text-white uppercase tracking-wider">Threat Intelligence Summary</h3>
        <p className="text-[10px] text-zinc-400 mt-1">
          Aggregated across {data.reduce((m, d) => Math.max(m, d.count), 0)} investigations
        </p>
      </div>
      <div className="flex-1 overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-zinc-400 text-[10px] uppercase tracking-widest border-y border-white/[0.04] bg-white/[0.01]">
              <th className="px-5 py-3 font-medium">Source</th>
              <th className="px-5 py-3 font-medium">Reputation</th>
              <th className="px-5 py-3 font-medium">Detections</th>
              <th className="px-5 py-3 font-medium">Avg Confidence</th>
            </tr>
          </thead>
          <tbody>
            {data.map((row, i) => (
              <tr key={i} className="border-b border-white/[0.04] last:border-0 hover:bg-white/[0.01] transition-colors">
                <td className="px-5 py-4">
                  <div className="flex items-center gap-3">
                    <span className={`w-8 h-6 rounded flex items-center justify-center text-[9px] font-bold ${repBg(row.reputation)} ${repColor(row.reputation)}`}>
                      {row.short}
                    </span>
                    <span className="font-medium text-zinc-200 text-xs">{row.source}</span>
                  </div>
                </td>
                <td className={`px-5 py-4 text-xs font-mono ${repColor(row.reputation)}`}>{row.reputation || '—'}</td>
                <td className="px-5 py-4 text-zinc-300 text-xs font-mono">{row.totalDetections}</td>
                <td className="px-5 py-4 text-zinc-300 text-xs font-mono">{row.avgConfidence}%</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
