import { motion } from 'framer-motion';
import { SpotlightCard } from '@/components/ui/SpotlightCard';
import { cn } from '@/utils/cn';
import { TrendingUp, TrendingDown, Minus } from 'lucide-react';
import React from 'react';

export function StatCard({
  label,
  value,
  tone = 'default',
  trend,
  trendDirection,
  icon,
  delay = 0,
}: {
  label: string;
  value: string | number | React.ReactNode;
  tone?: 'default' | 'success' | 'warning' | 'critical' | 'primary';
  trend?: string;
  trendDirection?: 'up' | 'down' | 'flat';
  icon?: React.ReactNode;
  delay?: number;
}) {
  const tones: Record<string, { text: string; bg: string; iconText: string; iconBg: string }> = {
    default: { text: 'text-white', bg: 'bg-[#0B1120]', iconText: 'text-blue-400', iconBg: 'bg-blue-500/10 border-blue-500/20' },
    success: { text: 'text-emerald-400', bg: 'bg-[#0B1120]', iconText: 'text-emerald-400', iconBg: 'bg-emerald-500/10 border-emerald-500/20' },
    warning: { text: 'text-amber-400', bg: 'bg-[#0B1120]', iconText: 'text-amber-400', iconBg: 'bg-amber-500/10 border-amber-500/20' },
    critical: { text: 'text-red-400', bg: 'bg-[#0B1120]', iconText: 'text-red-400', iconBg: 'bg-red-500/10 border-red-500/20' },
    primary: { text: 'text-emerald-400', bg: 'bg-[#0B1120]', iconText: 'text-emerald-400', iconBg: 'bg-emerald-500/10 border-emerald-500/20' },
  };

  const t = tones[tone];

  return (
    <motion.div
      initial={{ opacity: 0, y: 16 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.5, delay, ease: [0.25, 0.46, 0.45, 0.94] }}
      className="h-full"
    >
      <div className={cn("p-5 h-full rounded-lg border border-white/[0.04] flex flex-col justify-between", t.bg)}>
        <div className="flex justify-between items-start">
          <div>
            <p className="text-[10px] font-semibold text-zinc-400 uppercase tracking-widest mb-2">{label}</p>
            <div className={cn('text-3xl font-bold tracking-tight', t.text)}>{value}</div>
          </div>
          {icon && (
            <div className={cn("w-10 h-10 rounded border flex items-center justify-center shrink-0", t.iconBg, t.iconText)}>
              {icon}
            </div>
          )}
        </div>
        
        {trend && (
          <div className="mt-4 flex items-center gap-1.5 text-[11px] font-medium">
            {trendDirection === 'up' && <TrendingUp size={12} className="text-emerald-500" />}
            {trendDirection === 'down' && <TrendingDown size={12} className="text-red-500" />}
            {trendDirection === 'flat' && <Minus size={12} className="text-zinc-500" />}
            <span className="text-zinc-500">
              <span className={trendDirection === 'up' ? 'text-emerald-500' : trendDirection === 'down' ? 'text-red-500' : 'text-zinc-400'}>
                {trend}
              </span> vs last 30 days
            </span>
          </div>
        )}
      </div>
    </motion.div>
  );
}
