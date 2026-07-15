import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import type { Verdict } from '@/types';
import { useMemo } from 'react';

const COLORS: Record<Verdict, string> = {
  malicious: '#ef4444',
  suspicious: '#f59e0b',
  safe: '#10b981',
};

export function VerdictPieChart({ data }: { data: { verdict: Verdict; count: number }[] }) {
  const total = useMemo(() => data.reduce((acc, curr) => acc + curr.count, 0), [data]);
  
  return (
    <div className="rounded-lg border border-white/[0.04] bg-[#0B1120] p-5 h-full flex flex-col">
      <h3 className="text-[11px] font-bold text-white uppercase tracking-wider mb-6">Verdict Breakdown</h3>
      <div className="flex-1 flex items-center h-[220px]">
        <div className="w-1/2 h-full relative">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={data}
                dataKey="count"
                nameKey="verdict"
                innerRadius={65}
                outerRadius={90}
                paddingAngle={0}
                stroke="none"
              >
                {(data || []).map((entry) => (
                  <Cell key={entry.verdict} fill={COLORS[entry.verdict]} />
                ))}
              </Pie>
              <Tooltip 
                contentStyle={{ 
                  background: '#0B1120', 
                  border: '1px solid rgba(255,255,255,0.1)', 
                  borderRadius: 8, 
                  fontSize: 12 
                }} 
              />
            </PieChart>
          </ResponsiveContainer>
          <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
            <span className="text-3xl font-bold text-white">{total}</span>
            <span className="text-xs text-zinc-500">Total</span>
          </div>
        </div>
        <div className="w-1/2 flex flex-col justify-center gap-4 pl-4">
          {data.map((item) => (
            <div key={item.verdict} className="flex items-center justify-between text-[11px]">
              <div className="flex items-center gap-2">
                <div className="w-2 h-2 rounded-full" style={{ backgroundColor: COLORS[item.verdict] }} />
                <span className="text-zinc-300 capitalize">{item.verdict}</span>
              </div>
              <div className="flex items-center gap-2">
                <span className="font-bold text-white">{item.count}</span>
                <span className="text-zinc-500 w-12 text-right">
                  {total > 0 ? Math.round((item.count / total) * 100) : 0}%
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
