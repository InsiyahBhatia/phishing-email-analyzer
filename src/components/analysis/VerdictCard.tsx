import { motion } from 'framer-motion';
import { ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react';
import type { Verdict } from '@/types';
import { cn } from '@/utils/cn';

const ICONS: Record<Verdict, typeof ShieldAlert> = {
  malicious: ShieldAlert,
  suspicious: ShieldQuestion,
  safe: ShieldCheck,
};

const COPY: Record<Verdict, string> = {
  malicious: 'This email is confirmed malicious. Immediate containment recommended.',
  suspicious: 'This email shows suspicious indicators. Manual review recommended.',
  safe: 'No malicious indicators detected in this email.',
};

const STYLES: Record<Verdict, { bg: string; text: string; border: string }> = {
  malicious: { bg: 'bg-red-500/10', text: 'text-red-400', border: 'border-red-500/20' },
  suspicious: { bg: 'bg-amber-500/10', text: 'text-amber-400', border: 'border-amber-500/20' },
  safe: { bg: 'bg-emerald-500/10', text: 'text-emerald-400', border: 'border-emerald-500/20' },
};

export function VerdictCard({ verdict, confidence, confidenceLabel }: { verdict: Verdict; confidence: number; confidenceLabel?: string }) {
  const v = (verdict || 'suspicious').toLowerCase() as Verdict;
  const Icon = ICONS[v] || ShieldQuestion;
  const displayVerdict = v.charAt(0).toUpperCase() + v.slice(1);
  const s = STYLES[v];

  return (
    <motion.div
      initial={{ opacity: 0, scale: 0.97 }}
      animate={{ opacity: 1, scale: 1 }}
      className={cn(
        'relative rounded-xl border p-6 flex items-center gap-5 overflow-hidden',
        s.bg, s.border
      )}
    >
      <div className={cn(
        'h-14 w-14 rounded-xl flex items-center justify-center shrink-0',
        s.bg, 'border', s.border
      )}>
        <Icon size={24} className={s.text} />
      </div>
      <div>
        <p className={cn('text-xl font-bold uppercase tracking-wide font-mono', s.text)}>{displayVerdict}</p>
        <p className="text-sm text-zinc-400 mt-1">{COPY[v]}</p>
        <p className="text-xs text-zinc-500 mt-1 font-mono">
          AI Confidence: {confidenceLabel || 'Medium'} ({confidence}%)
        </p>
      </div>
    </motion.div>
  );
}
