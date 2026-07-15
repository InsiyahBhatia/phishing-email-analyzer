import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/Card';
import { Badge } from '@/components/ui/Badge';
import type { MitreTechnique } from '@/types';

export function MitreCards({ techniques }: { techniques: MitreTechnique[] }) {
  const safeTechniques = (techniques || []).filter(t => t && typeof t === 'object');

  if (safeTechniques.length === 0) return null;

  return (
    <Card>
      <CardHeader><CardTitle>MITRE ATT&CK Mapping</CardTitle></CardHeader>
      <CardContent className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        {safeTechniques.map((t, i) => (
          <div key={t.id || i} className="rounded-lg border border-white/[0.06] bg-white/[0.02] p-4">
            <div className="flex items-center justify-between mb-2">
              <Badge variant="primary">{t.id || 'N/A'}</Badge>
              {t.tactic && <span className="text-[10px] text-zinc-500 uppercase tracking-widest font-mono">{t.tactic}</span>}
            </div>
            <p className="text-sm font-semibold text-white mb-1">{t.name || 'Unknown'}</p>
            {t.description && <p className="text-xs text-zinc-400 leading-relaxed">{t.description}</p>}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
