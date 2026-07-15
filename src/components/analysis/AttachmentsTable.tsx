import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/Card';
import { CopyButton } from '@/components/ui/CopyButton';

interface AttachmentData {
  filename?: string;
  type?: string;
  contentType?: string;
  size?: string | number;
  sha256?: string;
}

function formatSize(size: string | number | undefined): string {
  if (size === undefined || size === null) return '—';
  if (typeof size === 'string') return size;
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / 1024 / 1024).toFixed(2)} MB`;
}

export function AttachmentsTable({ attachments }: { attachments: AttachmentData[] }) {
  if (!attachments || !attachments.length) return null;

  const safeAttachments = attachments.filter(a => a && typeof a === 'object' && a.filename);

  if (!safeAttachments.length) return null;

  return (
    <Card>
      <CardHeader><CardTitle>Attachments</CardTitle></CardHeader>
      <CardContent className="space-y-2">
        {safeAttachments.map((a, i) => {
          const name = a.filename || `attachment-${i}`;
          const type = a.contentType || a.type || '—';
          const sha256 = a.sha256 || '';
          return (
            <div key={`${name}-${i}`} className="flex items-center gap-3 rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2.5">
              <div className="min-w-0 flex-1">
                <p className="text-sm text-white font-mono truncate">{name}</p>
                <p className="text-xs text-zinc-500">{type} · {formatSize(a.size)}</p>
              </div>
              {sha256 && (
                <>
                  <span className="text-xs font-mono text-zinc-500 truncate max-w-[140px]">{sha256.slice(0, 16)}...</span>
                  <CopyButton value={sha256} label="Hash" />
                </>
              )}
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}
