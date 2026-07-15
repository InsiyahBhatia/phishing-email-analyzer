import { Bar, BarChart, ResponsiveContainer, XAxis, YAxis, LabelList } from 'recharts';

export function MitreFrequencyChart({
  data,
}: {
  data: { techniqueId: string; techniqueName: string; count: number }[];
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
