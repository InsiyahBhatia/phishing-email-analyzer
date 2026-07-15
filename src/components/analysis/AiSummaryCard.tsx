import type { ReactNode } from 'react';
import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/Card';
import { Sparkles } from 'lucide-react';

function renderMarkdown(md: string) {
  if (!md || typeof md !== 'string') return <p className="text-sm text-zinc-500">No summary available.</p>;
  const lines = md.split('\n');
  const blocks: ReactNode[] = [];
  let listBuffer: string[] = [];

  const flushList = (key: string) => {
    if (listBuffer.length) {
      blocks.push(
        <ul key={key} className="list-disc list-inside space-y-1.5 my-3 text-zinc-400">
          {listBuffer.map((item, i) => (
            <li key={i} dangerouslySetInnerHTML={{ __html: inline(item) }} />
          ))}
        </ul>
      );
      listBuffer = [];
    }
  };

  const inline = (text: string) =>
    text.replace(/\*\*(.+?)\*\*/g, '<strong class="text-white font-semibold">$1</strong>')
        .replace(/`(.+?)`/g, '<code class="font-mono bg-emerald-500/10 text-emerald-400 px-1.5 py-0.5 rounded text-xs">$1</code>');

  lines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (trimmed.startsWith('- ')) {
      listBuffer.push(trimmed.slice(2));
      return;
    }
    flushList(`list-${idx}`);
    if (!trimmed) return;
    blocks.push(
      <p key={idx} className="text-sm leading-relaxed text-zinc-400 mb-2" dangerouslySetInnerHTML={{ __html: inline(trimmed) }} />
    );
  });
  flushList('list-final');
  return blocks;
}

export function AiSummaryCard({ summary }: { summary: string }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Sparkles size={14} className="text-emerald-500" />
          AI Summary
        </CardTitle>
      </CardHeader>
      <CardContent>{renderMarkdown(summary)}</CardContent>
    </Card>
  );
}
