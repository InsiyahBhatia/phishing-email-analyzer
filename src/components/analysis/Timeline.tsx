import { motion } from 'framer-motion';
import { Check, Loader2 } from 'lucide-react';
import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/Card';
import type { TimelineEvent } from '@/types';
import { formatDate } from '@/utils/format';

export function Timeline({ events }: { events: TimelineEvent[] }) {
  return (
    <Card>
      <CardHeader><CardTitle>Investigation Timeline</CardTitle></CardHeader>
      <CardContent>
        <div className="relative pl-6">
          <div className="absolute left-[9px] top-1 bottom-1 w-px bg-white/[0.06]" />
          {(events || []).map((event, i) => {
            const done = Boolean(event.timestamp);
            return (
              <motion.div
                key={event.stage || i}
                initial={{ opacity: 0, x: -8 }}
                animate={{ opacity: 1, x: 0 }}
                transition={{ delay: i * 0.08 }}
                className="relative pb-6 last:pb-0"
              >
                <div
                  className={`absolute -left-6 h-[18px] w-[18px] rounded-full flex items-center justify-center ${
                    done ? 'bg-emerald-500' : 'bg-white/[0.06]'
                  }`}
                >
                  {done ? <Check size={11} className="text-white" /> : <Loader2 size={11} className="text-zinc-500 animate-spin" />}
                </div>
                <p className="text-sm font-medium text-white">{event.label || event.stage || 'Step'}</p>
                <p className="text-xs text-zinc-500 font-mono mt-0.5">
                  {event.timestamp ? formatDate(event.timestamp) : 'Pending'}
                  {event.durationMs ? ` · ${(event.durationMs / 1000).toFixed(1)}s` : ''}
                </p>
              </motion.div>
            );
          })}
        </div>
      </CardContent>
    </Card>
  );
}
