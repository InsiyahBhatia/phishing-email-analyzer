import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search } from 'lucide-react';

export function Topbar({ title, subtitle }: { title: string; subtitle?: string }) {
  const [query, setQuery] = useState('');
  const navigate = useNavigate();

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    if (query.trim()) {
      navigate(`/history?q=${encodeURIComponent(query.trim())}`);
    }
  };

  return (
    <header className="h-14 border-b border-white/[0.06] flex items-center justify-between px-6 shrink-0 bg-[#080D19]/80 backdrop-blur-sm">
      <div>
        <h1 className="text-sm font-semibold text-white">{title}</h1>
        {subtitle && <p className="text-[11px] text-zinc-500 mt-0.5">{subtitle}</p>}
      </div>
      
      <form onSubmit={handleSearch} className="flex items-center gap-4">
        <div className="hidden sm:flex items-center gap-2 rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-1.5 w-64 focus-within:border-emerald-500/30 transition-colors">
          <Search size={14} className="text-zinc-500" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search investigations..."
            className="bg-transparent text-sm outline-none placeholder:text-zinc-600 w-full text-white"
          />
        </div>
        
        <div className="h-8 w-8 rounded-lg bg-gradient-to-br from-emerald-500 to-emerald-600 flex items-center justify-center text-xs font-bold text-white">
          PS
        </div>
      </form>
    </header>
  );
}
