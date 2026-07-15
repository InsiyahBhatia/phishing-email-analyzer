import type { ReactNode } from 'react';
import { cn } from '@/utils/cn';

export function Badge({
  children,
  className,
  variant = 'default',
}: {
  children: ReactNode;
  className?: string;
  variant?: 'default' | 'success' | 'warning' | 'critical' | 'primary';
}) {
  const variants: Record<string, string> = {
    default: 'bg-white/5 text-zinc-400 border-white/[0.06]',
    success: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20',
    warning: 'bg-amber-500/10 text-amber-400 border-amber-500/20',
    critical: 'bg-red-500/10 text-red-400 border-red-500/20',
    primary: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20',
  };
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-full border px-2 py-0.5 text-[10px] font-semibold font-mono uppercase tracking-wider',
        variants[variant],
        className
      )}
    >
      {children}
    </span>
  );
}
