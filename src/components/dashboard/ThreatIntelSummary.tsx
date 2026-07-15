import { useEffect, useState } from 'react';
import { ArrowRight } from 'lucide-react';

interface ThreatSource {
  source: string;
  reputation: string;
  detections: number;
  confidence: number;
  category: string;
}

const SHORT: Record<string, string> = {
  VirusTotal: 'VT',
  VT: 'VT',
  'AlienVault OTX': 'OTX',
  OTX: 'OTX',
  AbuseIPDB: 'AIP',
  AIP: 'AIP',
};

function repColor(rep: string) {
  const r = (rep || '').toLowerCase();
  if (r === 'malicious' || r === 'suspicious') return 'text-red-400';
  if (r === 'clean' || r === 'trusted') return 'text-emerald-400';
  return 'text-zinc-300';
}

function repBg(rep: string) {
  const r = (rep || '').toLowerCase();
  if (r === 'malicious' || r === 'suspicious') return 'bg-red-500/10';
  if (r === 'clean' || r === 'trusted') return 'bg-emerald-500/10';
  return 'bg-zinc-500/10';
}

export function ThreatIntelSummary() {
  const [data, setData] = useState<ThreatSource[]>([]);

  useEffect(() => {
    fetch('/api/dashboard/recent')
      .then(r => r.json())
      .then((rows: any[]) => {
        if (!Array.isArray(rows) || rows.length === 0) return;
        const latest = rows[0];
        return fetch(`/api/investigation/${latest.id}`);
      })
      .then(r => r?.json())
      .then(inv => {
        if (inv && Array.isArray(inv.threatIntel) && inv.threatIntel.length > 0) {
          setData(inv.threatIntel);
        }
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
      </div>
      <div className="flex-1 overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-zinc-400 text-[10px] uppercase tracking-widest border-y border-white/[0.04] bg-white/[0.01]">
              <th className="px-5 py-3 font-medium">Source</th>
              <th className="px-5 py-3 font-medium">Reputation</th>
              <th className="px-5 py-3 font-medium">Detections</th>
              <th className="px-5 py-3 font-medium">Confidence</th>
            </tr>
          </thead>
          <tbody>
            {data.map((row, i) => (
              <tr key={i} className="border-b border-white/[0.04] last:border-0 hover:bg-white/[0.01] transition-colors">
                <td className="px-5 py-4">
                  <div className="flex items-center gap-3">
                    <span className={`w-8 h-6 rounded flex items-center justify-center text-[9px] font-bold ${repBg(row.reputation)} ${repColor(row.reputation)}`}>
                      {SHORT[row.source] || row.source?.slice(0, 3)?.toUpperCase()}
                    </span>
                    <span className="font-medium text-zinc-200 text-xs">{row.source}</span>
                  </div>
                </td>
                <td className={`px-5 py-4 text-xs font-mono ${repColor(row.reputation)}`}>{row.reputation || '—'}</td>
                <td className="px-5 py-4 text-zinc-300 text-xs font-mono">{row.detections ?? '—'}</td>
                <td className="px-5 py-4 text-zinc-300 text-xs font-mono">{row.confidence != null ? `${row.confidence}%` : '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
