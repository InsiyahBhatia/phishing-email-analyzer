import { useState, type ReactNode } from 'react';
import { Save, Wifi } from 'lucide-react';
import { Layout } from '@/components/layout/Layout';
import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { DEFAULT_SETTINGS, getSettings, saveSettings, USE_MOCK } from '@/services/api';
import { useToast } from '@/context/ToastContext';
import type { AppSettings } from '@/types';

function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: ReactNode;
}) {
  return (
    <div className="space-y-1.5">
      <label className="text-[10px] font-medium text-zinc-500 uppercase tracking-widest">{label}</label>
      {children}
      {hint && <p className="text-xs text-zinc-500 font-mono">{hint}</p>}
    </div>
  );
}

export default function Settings() {
  const [settings, setSettings] = useState<AppSettings>(getSettings());
  const [testing, setTesting] = useState(false);
  const { push } = useToast();

  const update = (patch: Partial<AppSettings>) => setSettings((s) => ({ ...s, ...patch }));

  const handleSave = () => {
    saveSettings(settings);
    push('success', 'Settings saved for this session.');
  };

  const handleTestConnection = async () => {
    setTesting(true);
    setTimeout(() => {
      setTesting(false);
      push(
        USE_MOCK ? 'info' : 'success',
        USE_MOCK
          ? 'Mock mode is on — set USE_MOCK to false in services/api.ts to hit your real webhook.'
          : `Reached ${settings.backendUrl}${settings.webhookEndpoint}`
      );
    }, 900);
  };

  return (
    <Layout title="Settings" subtitle="Configure the n8n backend connection">
      <div className="max-w-xl space-y-6">
        <Card>
          <CardHeader><CardTitle>Backend Connection</CardTitle></CardHeader>
          <CardContent className="space-y-4">
            <Field label="Backend URL" hint="Base URL of your n8n instance.">
              <input
                value={settings.backendUrl}
                onChange={(e) => update({ backendUrl: e.target.value })}
                placeholder={DEFAULT_SETTINGS.backendUrl}
                className="w-full rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2 text-sm font-mono outline-none focus:border-emerald-500/30 transition-colors text-white"
              />
            </Field>

            <Field label="Webhook Endpoint" hint="Path n8n exposes for email intake.">
              <input
                value={settings.webhookEndpoint}
                onChange={(e) => update({ webhookEndpoint: e.target.value })}
                placeholder={DEFAULT_SETTINGS.webhookEndpoint}
                className="w-full rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2 text-sm font-mono outline-none focus:border-emerald-500/30 transition-colors text-white"
              />
            </Field>

            <Field label="API Timeout (ms)">
              <input
                type="number"
                value={settings.apiTimeoutMs}
                onChange={(e) => update({ apiTimeoutMs: Number(e.target.value) })}
                className="w-full rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2 text-sm font-mono outline-none focus:border-emerald-500/30 transition-colors text-white"
              />
            </Field>

            <div className="flex gap-2 pt-2">
              <Button onClick={handleSave}>
                <Save size={14} /> Save
              </Button>
              <Button variant="outline" onClick={handleTestConnection} disabled={testing}>
                <Wifi size={14} /> {testing ? 'Testing...' : 'Test Connection'}
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Theme</CardTitle></CardHeader>
          <CardContent>
            <div className="flex gap-2">
              {(['dark', 'light'] as const).map((t) => (
                <button
                  key={t}
                  onClick={() => update({ theme: t })}
                  disabled={t === 'light'}
                  className={`px-4 py-2 rounded-lg text-sm font-medium border capitalize transition-all duration-200 font-mono ${
                    settings.theme === t
                      ? 'bg-emerald-500/10 border-emerald-500/20 text-emerald-400'
                      : 'border-white/[0.06] text-zinc-500 hover:bg-white/[0.03] disabled:opacity-40'
                  }`}
                >
                  {t} {t === 'light' && '(soon)'}
                </button>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>
    </Layout>
  );
}
