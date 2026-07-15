import { Link2 } from 'lucide-react';
import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/Card';
import { CopyButton } from '@/components/ui/CopyButton';
import { Badge } from '@/components/ui/Badge';

interface IocData {
  id?: string;
  type?: string;
  value?: string | { filename?: string; contentType?: string; size?: number; sha256?: string; contentBase64?: string };
  riskLevel?: string;
  context?: string;
}

function getIocValue(ioc: IocData): string {
  if (!ioc.value) return '—';
  if (typeof ioc.value === 'string') return ioc.value;
  if (typeof ioc.value === 'object') {
    return ioc.value.filename || JSON.stringify(ioc.value);
  }
  return String(ioc.value);
}

function getIocType(ioc: IocData): string {
  if (typeof ioc.type === 'string') return ioc.type;
  return 'unknown';
}

function getIocRiskLevel(ioc: IocData): string {
  if (typeof ioc.riskLevel === 'string') return ioc.riskLevel;
  return 'suspicious';
}

export function IocList({ iocs }: { iocs: IocData[] }) {
  const safeIocs = (iocs || []).filter(i => {
    if (!i || typeof i !== 'object') return false;
    const val = i.value;
    if (typeof val === 'string' && val.length > 0) return true;
    if (typeof val === 'object' && val !== null && (val.filename || val.sha256)) return true;
    return false;
  });

  if (safeIocs.length === 0) {
    return (
      <Card>
        <CardHeader><CardTitle>Indicators of Compromise</CardTitle></CardHeader>
        <CardContent>
          <p className="text-sm text-zinc-500 text-center py-4">
            No explicit IOCs identified. Analysis relied on sender reputation, content, and authentication anomalies.
          </p>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader><CardTitle>Indicators of Compromise</CardTitle></CardHeader>
      <CardContent className="space-y-2">
        {safeIocs.map((ioc, i) => {
          const value = getIocValue(ioc);
          const type = getIocType(ioc);
          const riskLevel = getIocRiskLevel(ioc);
          const key = ioc.id || `ioc-${i}-${value.slice(0, 20)}`;
          return (
            <div key={key} className="flex items-center gap-3 rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2.5">
              <Link2 size={14} className="text-zinc-500 shrink-0" />
              <div className="min-w-0 flex-1">
                <p className="text-sm font-mono text-white truncate">{value}</p>
                {ioc.context && typeof ioc.context === 'string' && (
                  <p className="text-xs text-zinc-500 truncate">{ioc.context}</p>
                )}
              </div>
              <Badge variant={riskLevel === 'malicious' ? 'critical' : riskLevel === 'suspicious' ? 'warning' : 'success'}>
                {type}
              </Badge>
              <CopyButton value={value} label="IOC" />
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}
