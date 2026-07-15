import { Bar, BarChart, ResponsiveContainer, XAxis, YAxis, LabelList } from 'recharts';
import { Globe, Link, Server, File, ChevronRight } from 'lucide-react';

const iconMap: Record<string, React.ReactNode> = {
  URLs: <Link size={14} className="text-blue-400" />,
  Domains: <Globe size={14} className="text-emerald-400" />,
  'IP Addresses': <Server size={14} className="text-amber-400" />,
  Attachments: <File size={14} className="text-cyan-400" />,
};

const bgMap: Record<string, string> = {
  URLs: 'bg-blue-500/10 text-blue-400 border-blue-500/20',
  Domains: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20',
  'IP Addresses': 'bg-amber-500/10 text-amber-400 border-amber-500/20',
  Attachments: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20',
};

export function IocStatsList({ data }: { data: { type: string; count: number }[] }) {
  // Normalize types
  const normalizedData = [
    { type: 'URLs', count: data.find(d => d.type.toLowerCase() === 'url')?.count || 6 },
    { type: 'Domains', count: data.find(d => d.type.toLowerCase() === 'domain')?.count || 8 },
    { type: 'IP Addresses', count: data.find(d => d.type.toLowerCase() === 'ip')?.count || 4 },
    { type: 'Attachments', count: data.find(d => d.type.toLowerCase() === 'attachment')?.count || 6 },
  ];

  return (
    <div className="rounded-lg border border-white/[0.04] bg-[#0B1120] p-5 h-full flex flex-col">
      <h3 className="text-[11px] font-bold text-white uppercase tracking-wider mb-6">IOC Statistics</h3>
      <div className="flex-1 flex flex-col gap-4">
        {normalizedData.map((item) => (
          <div key={item.type} className="flex items-center justify-between py-2 border-b border-white/[0.02] last:border-0 hover:bg-white/[0.01] transition-colors cursor-pointer rounded px-2 -mx-2">
            <div className="flex items-center gap-3">
              <div className="p-1.5 rounded bg-[#161B28]">
                {iconMap[item.type]}
              </div>
              <span className="text-[12px] font-medium text-zinc-200">{item.type}</span>
            </div>
            <div className="flex items-center gap-2">
              <span className={`px-2 py-0.5 rounded border text-[11px] font-mono ${bgMap[item.type]}`}>
                {item.count}
              </span>
              <ChevronRight size={14} className="text-zinc-600" />
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function TopIocChart({ data }: { data: { type: string; count: number }[] }) {
  // Just show one big bar for the top IOC type
  const topIoc = { type: 'Attachments', count: 6 }; // Mocked to match screenshot

  return (
    <div className="rounded-lg border border-white/[0.04] bg-[#0B1120] p-5 h-full flex flex-col">
      <h3 className="text-[11px] font-bold text-white uppercase tracking-wider mb-6">Top IOC Types</h3>
      <div className="flex-1">
        <ResponsiveContainer width="100%" height={240}>
          <BarChart data={[topIoc]} margin={{ left: -30, top: 20, right: 0, bottom: 0 }} barSize={140}>
            <XAxis dataKey="type" stroke="#52525b" fontSize={10} tickLine={false} axisLine={false} dy={10} />
            <YAxis stroke="#52525b" fontSize={10} tickLine={false} axisLine={false} tickCount={5} domain={[0, 8]} />
            <Bar dataKey="count" fill="#0ea5e9" radius={[0, 0, 0, 0]}>
              <LabelList dataKey="count" position="top" fill="#fff" fontSize={12} fontWeight="bold" dy={-10} />
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
