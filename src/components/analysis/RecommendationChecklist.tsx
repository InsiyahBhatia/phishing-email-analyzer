import { useState } from 'react';
import { CheckSquare, Square } from 'lucide-react';
import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/Card';

export function RecommendationChecklist({ items }: { items: string[] }) {
  const [checked, setChecked] = useState<Record<number, boolean>>({});

  const toggle = (i: number) => setChecked((c) => ({ ...c, [i]: !c[i] }));

  const formatItem = (item: any): string => {
    if (typeof item === 'string') return item;
    if (item && typeof item === 'object') {
      if (item.action) return item.action;
      if (item.description) return item.description;
      if (item.text) return item.text;
      return JSON.stringify(item);
    }
    return String(item);
  };

  return (
    <Card>
      <CardHeader><CardTitle>Recommendations</CardTitle></CardHeader>
      <CardContent className="space-y-1">
        {(items || []).map((item, i) => (
          <button
            key={i}
            onClick={() => toggle(i)}
            className="w-full flex items-center gap-3 rounded-lg px-3 py-2.5 text-left hover:bg-white/[0.02] transition-colors"
          >
            {checked[i] ? (
              <CheckSquare size={16} className="text-emerald-500 shrink-0" />
            ) : (
              <Square size={16} className="text-zinc-600 shrink-0" />
            )}
            <span className={checked[i] ? 'text-sm text-zinc-500 line-through' : 'text-sm text-zinc-300'}>
              {formatItem(item)}
            </span>
          </button>
        ))}
      </CardContent>
    </Card>
  );
}
