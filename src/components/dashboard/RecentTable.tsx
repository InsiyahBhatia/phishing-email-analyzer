import { useNavigate } from 'react-router-dom';
import type { InvestigationSummary } from '@/types';
import { formatDate } from '@/utils/format';
import { Shield, AlertTriangle, CheckCircle, ArrowRight } from 'lucide-react';
import { cn } from '@/utils/cn';

const VERDICT_STYLES: Record<string, { bg: string, text: string, icon: React.ReactNode, dot: string }> = {
  malicious: { bg: 'bg-red-500/10', text: 'text-red-400', icon: <Shield size={10} />, dot: 'bg-red-500' },
  suspicious: { bg: 'bg-amber-500/10', text: 'text-amber-400', icon: <AlertTriangle size={10} />, dot: 'bg-amber-500' },
  safe: { bg: 'bg-emerald-500/10', text: 'text-emerald-400', icon: <CheckCircle size={10} />, dot: 'bg-emerald-500' },
};

export function RecentTable({ rows }: { rows: InvestigationSummary[] }) {
  const navigate = useNavigate();
  return (
    <div className="rounded-lg border border-white/[0.04] bg-[#0B1120] flex flex-col h-full">
      <div className="p-5">
        <h3 className="text-[11px] font-bold text-white uppercase tracking-wider">Recent Investigations</h3>
      </div>
      <div className="flex-1 overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-zinc-500 text-[10px] uppercase tracking-widest border-y border-white/[0.04] bg-white/[0.01]">
              <th className="px-5 py-3 font-medium">ID</th>
              <th className="px-5 py-3 font-medium">Subject</th>
              <th className="px-5 py-3 font-medium">Verdict</th>
              <th className="px-5 py-3 font-medium">Risk Score</th>
              <th className="px-5 py-3 font-medium">Date</th>
            </tr>
          </thead>
          <tbody>
            {(rows || []).slice(0, 5).map((row) => {
              const vStyle = VERDICT_STYLES[row.verdict] || VERDICT_STYLES.safe;
              return (
                <tr
                  key={row.id}
                  onClick={() => navigate(`/analysis/${row.id}`)}
                  className="border-b border-white/[0.04] hover:bg-white/[0.02] cursor-pointer transition-colors last:border-0"
                >
                  <td className="px-5 py-4 text-zinc-500 font-mono text-xs">{row.id || 'INV-000'}</td>
                  <td className="px-5 py-4 max-w-[200px] truncate font-medium text-zinc-200 text-xs">{row.subject}</td>
                  <td className="px-5 py-4">
                    <div className={cn("inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[10px] font-medium capitalize", vStyle.bg, vStyle.text, `border-${vStyle.text.split('-')[1]}-500/20`)}>
                      {vStyle.icon}
                      {row.verdict}
                    </div>
                  </td>
                  <td className="px-5 py-4">
                    <div className="flex items-center gap-2 font-mono text-xs text-white">
                      {row.riskScore}
                      <span className={cn("w-1.5 h-1.5 rounded-full", vStyle.dot)} />
                    </div>
                  </td>
                  <td className="px-5 py-4 text-zinc-500 text-xs font-mono">{formatDate(row.date)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <div className="p-4 border-t border-white/[0.04] flex justify-center">
        <button
          onClick={() => navigate('/history')}
          className="text-xs text-emerald-500 hover:text-emerald-400 font-medium transition-colors flex items-center gap-1"
        >
          View all investigations <ArrowRight size={12} />
        </button>
      </div>
    </div>
  );
}
