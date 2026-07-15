import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/Card';
import { CopyButton } from '@/components/ui/CopyButton';
import type { EmailHeaderInfo } from '@/types';
import { formatDate } from '@/utils/format';

function Row({ label, value }: { label: string; value: string }) {
  const displayValue = value || '—';
  return (
    <div className="flex items-start justify-between gap-3 py-2.5 border-t border-white/[0.04] first:border-0">
      <span className="text-[10px] text-zinc-500 uppercase tracking-widest shrink-0 pt-0.5 font-medium">{label}</span>
      <div className="flex items-center gap-2 min-w-0">
        <span className={`text-sm font-mono truncate text-right ${value ? 'text-white' : 'text-zinc-600'}`}>{displayValue}</span>
        {value && <CopyButton value={value} label={label} />}
      </div>
    </div>
  );
}

export function EmailInfoCard({ info }: { info: EmailHeaderInfo }) {
  if (!info) return null;
  return (
    <Card>
      <CardHeader><CardTitle>Email Information</CardTitle></CardHeader>
      <CardContent>
        <Row label="Sender" value={info.sender} />
        <Row label="Recipient" value={info.recipient} />
        <Row label="Subject" value={info.subject} />
        {info.replyTo && <Row label="Reply-To" value={info.replyTo} />}
        {info.returnPath && <Row label="Return-Path" value={info.returnPath} />}
        <Row label="Date" value={formatDate(info.date)} />
        <Row label="Message-ID" value={info.messageId} />
      </CardContent>
    </Card>
  );
}
