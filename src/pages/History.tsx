import { useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { Search, ChevronLeft, ChevronRight, ArrowUpDown } from 'lucide-react';
import { Layout } from '@/components/layout/Layout';
import { Card } from '@/components/ui/Card';
import { Badge } from '@/components/ui/Badge';
import { Skeleton } from '@/components/ui/Skeleton';
import type { InvestigationSummary, Verdict } from '@/types';
import { formatDate } from '@/utils/format';

const PAGE_SIZE = 8;
type SortKey = 'date' | 'riskScore';

export default function History() {
  const [rows, setRows] = useState<InvestigationSummary[] | null>(null);
  const [searchParams, setSearchParams] = useSearchParams();
  const [query, setQuery] = useState(searchParams.get('q') || '');
  const [verdictFilter, setVerdictFilter] = useState<Verdict | 'all'>('all');
  const [sortKey, setSortKey] = useState<SortKey>('date');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [page, setPage] = useState(1);
  const navigate = useNavigate();

  useEffect(() => {
    const q = searchParams.get('q');
    if (q) setQuery(q);
  }, [searchParams]);

  useEffect(() => {
    fetch('/api/dashboard/recent')
      .then((r) => r.json())
      .then((data) => {
        const mapped: InvestigationSummary[] = data.map((r: any) => ({
          id: r.id,
          date: r.date,
          subject: r.subject,
          sender: r.sender,
          verdict: r.verdict,
          riskScore: r.riskScore,
          status: r.status,
        }));
        setRows(mapped);
      })
      .catch(() => setRows([]));
  }, []);

  const filtered = useMemo(() => {
    if (!rows) return [];
    let out = rows.filter(
      (r) =>
        (verdictFilter === 'all' || r.verdict === verdictFilter) &&
        (r.subject.toLowerCase().includes(query.toLowerCase()) ||
          r.sender.toLowerCase().includes(query.toLowerCase()))
    );
    out = out.sort((a, b) => {
      const av = sortKey === 'date' ? new Date(a.date).getTime() : a.riskScore;
      const bv = sortKey === 'date' ? new Date(b.date).getTime() : b.riskScore;
      return sortDir === 'asc' ? av - bv : bv - av;
    });
    return out;
  }, [rows, query, verdictFilter, sortKey, sortDir]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const pageRows = filtered.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    else {
      setSortKey(key);
      setSortDir('desc');
    }
  };

  return (
    <Layout title="Investigations" subtitle="Search and review past email analyses">
      <Card className="mb-6 p-4 flex flex-col sm:flex-row gap-3">
        <div className="flex items-center gap-2 rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2 flex-1 focus-within:border-emerald-500/30 transition-colors">
          <Search size={14} className="text-zinc-500" />
          <input
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setPage(1);
            }}
            placeholder="Search by subject or sender..."
            className="bg-transparent text-sm outline-none placeholder:text-zinc-600 w-full text-white"
          />
        </div>
        <div className="flex gap-2">
          {(['all', 'malicious', 'suspicious', 'safe'] as const).map((v) => (
            <button
              key={v}
              onClick={() => {
                setVerdictFilter(v);
                setPage(1);
              }}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium border capitalize transition-colors font-mono ${
                verdictFilter === v
                  ? 'bg-emerald-500/10 border-emerald-500/20 text-emerald-400'
                  : 'border-white/[0.06] text-zinc-500 hover:bg-white/[0.03]'
              }`}
            >
              {v}
            </button>
          ))}
        </div>
      </Card>

      <Card>
        {!rows ? (
          <div className="p-5 space-y-2">
            {Array.from({ length: 6 }).map((_, i) => <Skeleton key={i} className="h-12" />)}
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-zinc-500 text-[10px] uppercase tracking-widest border-t border-white/[0.06]">
                    <th className="px-5 py-3 font-medium">
                      <button className="flex items-center gap-1 hover:text-emerald-500 transition-colors" onClick={() => toggleSort('date')}>
                        Date <ArrowUpDown size={11} />
                      </button>
                    </th>
                    <th className="px-5 py-3 font-medium">Subject</th>
                    <th className="px-5 py-3 font-medium">Sender</th>
                    <th className="px-5 py-3 font-medium">Verdict</th>
                    <th className="px-5 py-3 font-medium">
                      <button className="flex items-center gap-1 hover:text-emerald-500 transition-colors" onClick={() => toggleSort('riskScore')}>
                        Risk Score <ArrowUpDown size={11} />
                      </button>
                    </th>
                    <th className="px-5 py-3 font-medium">Status</th>
                    <th className="px-5 py-3 font-medium"></th>
                  </tr>
                </thead>
                <tbody>
                  {pageRows.map((row) => (
                    <tr key={row.id} className="border-t border-white/[0.04] hover:bg-white/[0.02] transition-colors">
                      <td className="px-5 py-3.5 text-zinc-500 text-xs whitespace-nowrap font-mono">{formatDate(row.date)}</td>
                      <td className="px-5 py-3.5 max-w-[240px] truncate font-medium text-white">{row.subject}</td>
                      <td className="px-5 py-3.5 text-zinc-400 font-mono text-xs max-w-[180px] truncate">{row.sender}</td>
                      <td className="px-5 py-3.5">
                        <Badge variant={row.verdict === 'malicious' ? 'critical' : row.verdict === 'suspicious' ? 'warning' : 'success'}>
                          {row.verdict}
                        </Badge>
                      </td>
                      <td className="px-5 py-3.5 font-bold font-mono text-white">{row.riskScore}</td>
                      <td className="px-5 py-3.5 text-zinc-500 text-xs capitalize font-mono">{row.status}</td>
                      <td className="px-5 py-3.5">
                        <button
                          onClick={() => navigate(`/analysis/${row.id}`)}
                          className="text-xs text-emerald-500 hover:text-emerald-400 font-mono transition-colors"
                        >
                          Open
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="flex items-center justify-between px-5 py-3 border-t border-white/[0.06]">
              <p className="text-xs text-zinc-500 font-mono">
                {(page - 1) * PAGE_SIZE + 1}–{Math.min(page * PAGE_SIZE, filtered.length)} of {filtered.length}
              </p>
              <div className="flex items-center gap-1">
                <button
                  disabled={page === 1}
                  onClick={() => setPage((p) => p - 1)}
                  className="h-7 w-7 flex items-center justify-center rounded-md border border-white/[0.06] disabled:opacity-40 hover:bg-white/[0.03] transition-colors"
                >
                  <ChevronLeft size={14} />
                </button>
                <span className="text-xs text-zinc-500 px-2 font-mono">{page}/{totalPages}</span>
                <button
                  disabled={page === totalPages}
                  onClick={() => setPage((p) => p + 1)}
                  className="h-7 w-7 flex items-center justify-center rounded-md border border-white/[0.06] disabled:opacity-40 hover:bg-white/[0.03] transition-colors"
                >
                  <ChevronRight size={14} />
                </button>
              </div>
            </div>
          </>
        )}
      </Card>
    </Layout>
  );
}
