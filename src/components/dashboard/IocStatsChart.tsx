import { Bar, BarChart, Cell, ResponsiveContainer, XAxis, YAxis, LabelList } from 'recharts';
import { Globe, Link, Server, File, Fingerprint, AtSign, ChevronRight } from 'lucide-react';

const iconMap: Record<string, React.ReactNode> = {
  URLs: <Link size={14} className="text-blue-400" />,
  Domains: <Globe size={14} className="text-emerald-400" />,
  'IP Addresses': <Server size={14} className="text-amber-400" />,
  Emails: <AtSign size={14} className="text-pink-400" />,
  Hashes: <Fingerprint size={14} className="text-purple-400" />,
  Attachments: <File size={14} className="text-cyan-400" />,
};

const bgMap: Record<string, string> = {
  URLs: 'bg-blue-500/10 text-blue-400 border-blue-500/20',
  Domains: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20',
  'IP Addresses': 'bg-amber-500/10 text-amber-400 border-amber-500/20',
  Emails: 'bg-pink-500/10 text-pink-400 border-pink-500/20',
  Hashes: 'bg-purple-500/10 text-purple-400 border-purple-500/20',
  Attachments: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20',
};

const barFill: Record<string, string> = {
  URLs: '#3b82f6',
  Domains: '#10b981',
  'IP Addresses': '#f59e0b',
  Emails: '#ec4899',
  Hashes: '#a855f7',
  Attachments: '#06b6d4',
};

// Raw backend keys (iocs JSON keys / mock names) -> canonical display label.
// The FastAPI dashboard endpoint returns keys like "urls", "domains", "ips",
// "emails", "sha256", "filenames", "attachments".
const TYPE_ALIASES: [string, string[]][] = [
  ['URLs', ['urls', 'url', 'links']],
  ['Domains', ['domains', 'domain']],
  ['IP Addresses', ['ips', 'ip', 'ip addresses', 'ipaddresses']],
  ['Emails', ['emails', 'email', 'email addresses']],
  ['Hashes', ['hashes', 'hash', 'sha256', 'sha1', 'md5']],
  ['Attachments', ['attachments', 'attachment', 'filenames', 'filename']],
];

// Raw keys that describe the SAME real-world artifacts — the parser exposes
// attachment filenames both as `attachments` (full objects) and `filenames`
// (the name list), so summing them would double-count. Within a group we take
// the max instead of summing.
const OVERLAP_GROUPS: string[][] = [['attachments', 'filenames']];

/**
 * Normalize raw IOC stats (whatever key naming the source uses) into canonical
 * display labels, merging aliases (e.g. sha256+sha1+md5 -> Hashes) and sorting
 * by count descending. Falls back to the raw type string for unknown keys.
 */
export function normalizeIocStats(data: { type: string; count: number }[]): { type: string; count: number }[] {
  const labelOf = (raw: string): string => {
    for (const [canonical, aliases] of TYPE_ALIASES) {
      if (aliases.includes(raw)) return canonical;
    }
    return raw;
  };

  // per-raw-key counts first, so overlap groups can be collapsed correctly
  const perKey = new Map<string, number>();
  for (const d of data || []) {
    const key = String(d.type ?? '').toLowerCase();
    perKey.set(key, (perKey.get(key) || 0) + (Number(d.count) || 0));
  }

  const merged = new Map<string, number>();
  for (const [key, count] of perKey) {
    const label = labelOf(key);
    if (!merged.has(label)) {
      merged.set(label, count);
    } else if (OVERLAP_GROUPS.some(g => g.includes(key))) {
      merged.set(label, Math.max(merged.get(label)!, count));
    } else {
      merged.set(label, merged.get(label)! + count);
    }
  }

  return [...merged.entries()]
    .map(([type, count]) => ({ type, count }))
    .sort((a, b) => b.count - a.count);
}

export function IocStatsList({ data }: { data: { type: string; count: number }[] }) {
  const normalizedData = normalizeIocStats(data);

  return (
    <div className="rounded-lg border border-white/[0.04] bg-[#0B1120] p-5 h-full flex flex-col">
      <h3 className="text-[11px] font-bold text-white uppercase tracking-wider mb-6">IOC Statistics</h3>
      <div className="flex-1 flex flex-col gap-4">
        {normalizedData.length === 0 ? (
          <div className="h-full flex items-center justify-center">
            <p className="text-sm text-zinc-500">No IOC data available.</p>
          </div>
        ) : (
          normalizedData.map((item) => (
            <div
              key={item.type}
              className="flex items-center justify-between py-2 border-b border-white/[0.02] last:border-0 hover:bg-white/[0.01] transition-colors cursor-pointer rounded px-2 -mx-2"
            >
              <div className="flex items-center gap-3">
                <div className="p-1.5 rounded bg-[#161B28]">
                  {iconMap[item.type] ?? <File size={14} className="text-zinc-400" />}
                </div>
                <span className="text-[12px] font-medium text-zinc-200">{item.type}</span>
              </div>
              <div className="flex items-center gap-2">
                <span className={`px-2 py-0.5 rounded border text-[11px] font-mono ${bgMap[item.type] ?? 'bg-zinc-500/10 text-zinc-300 border-zinc-500/20'}`}>
                  {item.count}
                </span>
                <ChevronRight size={14} className="text-zinc-600" />
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

export function TopIocChart({ data }: { data: { type: string; count: number }[] }) {
  // Real top-IOC breakdown from the passed data (sorted desc), not hardcoded.
  const normalizedData = normalizeIocStats(data);

  return (
    <div className="rounded-lg border border-white/[0.04] bg-[#0B1120] p-5 h-full flex flex-col">
      <h3 className="text-[11px] font-bold text-white uppercase tracking-wider mb-6">Top IOC Types</h3>
      <div className="flex-1">
        {normalizedData.length === 0 ? (
          <div className="h-full flex items-center justify-center">
            <p className="text-sm text-zinc-500">No IOC data available.</p>
          </div>
        ) : (
          <ResponsiveContainer width="100%" height={240}>
            <BarChart data={normalizedData} layout="vertical" margin={{ left: 90, top: 0, right: 30, bottom: 0 }} barSize={16}>
              <XAxis
                type="number"
                stroke="#52525b"
                fontSize={10}
                tickLine={false}
                axisLine={false}
                tickCount={5}
              />
              <YAxis
                type="category"
                dataKey="type"
                stroke="#a1a1aa"
                fontSize={10}
                tickLine={false}
                axisLine={false}
                width={90}
                tickFormatter={(val: string) => (val.length > 14 ? val.substring(0, 14) + '…' : val)}
              />
              <Bar dataKey="count" radius={[0, 2, 2, 0]}>
                {normalizedData.map((entry) => (
                  <Cell key={entry.type} fill={barFill[entry.type] || '#8b5cf6'} />
                ))}
                <LabelList dataKey="count" position="right" fill="#fff" fontSize={11} fontWeight="bold" />
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        )}
      </div>
    </div>
  );
}
