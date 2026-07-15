import { useState } from 'react';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/Card';
import { CopyButton } from '@/components/ui/CopyButton';

export function HeadersBlock({ raw }: { raw: string }) {
  const [open, setOpen] = useState(false);
  const hasHeaders = raw && raw.trim().length > 0;

  return (
    <Card>
      <CardHeader className="cursor-pointer" onClick={() => setOpen((o) => !o)}>
        <CardTitle className="flex items-center gap-2">
          {open ? <ChevronDown size={14} className="text-emerald-500" /> : <ChevronRight size={14} />}
          Email Headers
        </CardTitle>
        {open && hasHeaders && (
          <div onClick={(e) => e.stopPropagation()}>
            <CopyButton value={raw} label="Headers" />
          </div>
        )}
      </CardHeader>
      {open && (
        <CardContent>
          {hasHeaders ? (
            <pre className="rounded-lg bg-white/[0.02] border border-white/[0.06] p-4 text-xs font-mono text-zinc-400 overflow-x-auto whitespace-pre-wrap leading-relaxed">
              {raw}
            </pre>
          ) : (
            <p className="text-sm text-zinc-500 text-center py-4">Raw email headers were not available for this investigation.</p>
          )}
        </CardContent>
      )}
    </Card>
  );
}
