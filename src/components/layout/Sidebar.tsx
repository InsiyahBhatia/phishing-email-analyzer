import { useState } from 'react';
import { NavLink } from 'react-router-dom';
import { LayoutDashboard, UploadCloud, History, PanelLeftClose, PanelLeft } from 'lucide-react';
import { cn } from '@/utils/cn';

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/upload', label: 'Analyze', icon: UploadCloud },
  { to: '/history', label: 'History', icon: History },
];

export function Sidebar() {
  const [open, setOpen] = useState(true);

  return (
    <>
      <div
        className={cn(
          'fixed inset-0 bg-black/50 z-40 md:hidden transition-opacity duration-200',
          open ? 'opacity-100' : 'opacity-0 pointer-events-none'
        )}
        onClick={() => setOpen(false)}
      />

      <div
        className={cn(
          'hidden md:flex flex-col border-r border-white/[0.06] bg-[#080D19] h-screen shrink-0 overflow-hidden transition-all duration-300',
          open ? 'w-60' : 'w-[72px]'
        )}
      >
        <div className="flex items-center justify-between h-16 px-4 border-b border-white/[0.06]">
          {open ? (
            <p className="text-sm font-semibold text-white truncate">PhishScope AI</p>
          ) : (
            <p className="text-sm font-bold text-white text-center w-full">PS</p>
          )}
          <button
            onClick={() => setOpen(!open)}
            className="text-zinc-500 hover:text-white transition-colors hidden md:block shrink-0"
          >
            {open ? <PanelLeftClose size={16} /> : <PanelLeft size={16} />}
          </button>
        </div>

        <nav className="flex-1 py-4 px-3 space-y-1">
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === '/'}
              className={({ isActive }) =>
                cn(
                  'relative flex items-center gap-3 rounded-lg transition-colors duration-150',
                  open ? 'px-3 py-2.5' : 'px-0 py-2.5 justify-center',
                  isActive
                    ? 'bg-emerald-500/10 text-emerald-400'
                    : 'text-zinc-500 hover:text-white hover:bg-white/[0.03]'
                )
              }
            >
              {({ isActive }) => (
                <>
                  {isActive && (
                    <div className="absolute left-0 top-1/2 -translate-y-1/2 w-0.5 h-5 bg-emerald-500 rounded-r-full" />
                  )}
                  <item.icon size={18} strokeWidth={isActive ? 2 : 1.5} />
                  {open && <span className="text-sm font-medium whitespace-nowrap">{item.label}</span>}
                </>
              )}
            </NavLink>
          ))}
        </nav>

        <div className="p-3 border-t border-white/[0.06]">
          {open ? (
            <div className="rounded-lg bg-white/[0.02] border border-white/[0.06] p-3">
              <div className="flex items-center gap-2 mb-1">
                <span className="relative flex h-2 w-2">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-500 opacity-75" />
                  <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500" />
                </span>
                <span className="text-xs font-medium text-white">n8n</span>
              </div>
              <p className="text-[10px] text-zinc-500 font-mono">webhook connected</p>
            </div>
          ) : (
            <div className="flex justify-center">
              <span className="relative flex h-2 w-2">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-500 opacity-75" />
                <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500" />
              </span>
            </div>
          )}
        </div>
      </div>
    </>
  );
}
