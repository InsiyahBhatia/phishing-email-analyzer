import { Bar, BarChart, ResponsiveContainer, XAxis, YAxis, LabelList } from 'recharts';
import { Target } from 'lucide-react';

type MitreDatum = { techniqueId: string; techniqueName: string; count: number };

function SingleTechnique({ data }: { data: MitreDatum }) {
  return (
    <div className="h-full flex flex-col items-center justify-center text-center gap-3 py-4">
      <div className="w-16 h-16 rounded-2xl bg-violet-500/15 border border-violet-500/20 flex items-center justify-center">
        <Target size={26} className="text-violet-400" />
      </div>
      <div>
        <p className="text-[11px] font-bold text-violet-300 uppercase tracking-wider">
          {data.techniqueId}
        </p>
        <p className="text-base font-semibold text-white mt-1">{data.techniqueName}</p>
      </div>
      <div className="flex items-baseline gap-1.5">
        <span className="text-4xl font-bold text-white">{data.count}</span>
        <span className="text-xs text-zinc-500">investigations</span>
      </div>
      <div className="w-full max-w-[220px] h-1.5 rounded-full bg-white/[0.06] overflow-hidden">
        <div className="h-full rounded-full bg-gradient-to-r from-violet-500 to-fuchsia-500" style={{ width: '100%' }} />
      </div>
    </div>
  );
}

export function MitreFrequencyChart({
  data,
}: {
  data: MitreDatum[];
}) {
  const formattedData = data.map(d => ({
    ...d,
    label: `${d.techniqueId}    ${d.techniqueName}`
  }));

  return (
    <div className="rounded-lg border border-white/[0.04] bg-[#0B1120] p-5 h-full flex flex-col">
      <h3 className="text-[11px] font-bold text-white uppercase tracking-wider mb-6">MITRE ATT&CK Top Techniques</h3>
      <div className="flex-1">
        {(!data || data.length === 0) ? (
          <div className="h-full flex items-center justify-center">
            <p className="text-sm text-zinc-500">No technique data available.</p>
          </div>
        ) : data.length === 1 ? (
          // A single technique doesn't need a chart — show a highlight card instead.
          <SingleTechnique data={data[0]} />
        ) : (
          <ResponsiveContainer width="100%" height={240}>
            <BarChart data={formattedData} layout="vertical" margin={{ left: 140, top: 0, right: 30, bottom: 0 }} barSize={16}>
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
                dataKey="label"
                stroke="#a1a1aa"
                fontSize={10}
                tickLine={false}
                axisLine={false}
                width={140}
                tickFormatter={(val) => {
                  if (val.length > 25) return val.substring(0, 25) + '...';
                  return val;
                }}
              />
              <Bar dataKey="count" fill="#8b5cf6" radius={[0, 2, 2, 0]}>
                <LabelList dataKey="count" position="right" fill="#fff" fontSize={11} fontWeight="bold" />
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        )}
      </div>
    </div>
  );
}
