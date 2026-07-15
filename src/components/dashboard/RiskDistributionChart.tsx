import { Bar, BarChart, ResponsiveContainer, XAxis, YAxis, Cell, LabelList } from 'recharts';
import { Info } from 'lucide-react';

export function RiskDistributionChart({ data }: { data: { bucket: string; count: number }[] }) {
  // Map standard buckets to colors
  const getColor = (bucket: string) => {
    if (bucket.toLowerCase().includes('high')) return '#ef4444'; // Red
    if (bucket.toLowerCase().includes('medium')) return '#f59e0b'; // Orange
    if (bucket.toLowerCase().includes('low')) return '#10b981'; // Green
    return '#3b82f6';
  };

  return (
    <div className="rounded-lg border border-white/[0.04] bg-[#0B1120] p-5 h-full flex flex-col">
      <div className="flex items-center gap-1.5 mb-6">
        <h3 className="text-[11px] font-bold text-white uppercase tracking-wider">Risk Distribution</h3>
        <Info size={12} className="text-zinc-500" />
      </div>
      <div className="flex-1">
        <ResponsiveContainer width="100%" height={220}>
          <BarChart data={data} margin={{ left: -25, top: 20, right: 0, bottom: 0 }} barSize={100}>
            <XAxis 
              dataKey="bucket" 
              stroke="#52525b" 
              fontSize={10} 
              tickLine={false} 
              axisLine={false} 
              dy={10}
            />
            <YAxis 
              stroke="#52525b" 
              fontSize={10} 
              tickLine={false} 
              axisLine={false}
              tickCount={5}
            />
            <Bar dataKey="count" radius={[0, 0, 0, 0]}>
              {data.map((entry, index) => (
                <Cell key={`cell-${index}`} fill={getColor(entry.bucket)} />
              ))}
              <LabelList dataKey="count" position="top" fill="#fff" fontSize={12} fontWeight="bold" dy={-10} />
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
