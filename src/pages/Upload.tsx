import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ScanSearch } from 'lucide-react';
import { Layout } from '@/components/layout/Layout';
import { Dropzone } from '@/components/upload/Dropzone';
import { UploadProgress } from '@/components/upload/UploadProgress';
import { Button } from '@/components/ui/Button';
import { analyzeEmail } from '@/services/api';
import { useToast } from '@/context/ToastContext';
import type { UploadProgressState } from '@/types';

export default function Upload() {
  const [file, setFile] = useState<File | null>(null);
  const [state, setState] = useState<UploadProgressState>({ progress: 0, stage: 'idle' });
  const navigate = useNavigate();
  const { push } = useToast();

  const handleAnalyze = async () => {
    if (!file) return;
    setState({ progress: 0, stage: 'uploading' });
    try {
      const result = await analyzeEmail(file, (progress) => {
        setState({ progress, stage: progress < 100 ? 'uploading' : 'processing' });
      });

      // If the webhook returned real data (not just success:true), use it directly
      if (result.emailInfo?.sender) {
        setState({ progress: 100, stage: 'done' });
        push('success', 'Analysis complete. Opening report...');
        setTimeout(() => navigate(`/analysis/${result.id}`, { state: { result } }), 500);
        return;
      }

      // n8n webhook only returned { success: true } — fetch the latest investigation from DB
      setState({ progress: 95, stage: 'processing' });
      const recent = await fetch('/api/dashboard/recent').then(r => r.json());

      if (Array.isArray(recent) && recent.length > 0) {
        const latest = recent[0];
        const fullResult = await fetch(`/api/investigation/${latest.id}`).then(r => r.json());

        if (fullResult && !fullResult.error) {
          // Normalize the DB response into AnalysisResult shape
          const rawIocs = fullResult.iocs || {};
          const iocs: Array<{ id: string; type: string; value: string; riskLevel: string }> = [];
          if (rawIocs.urls && Array.isArray(rawIocs.urls)) {
            rawIocs.urls.forEach((url: string, i: number) => iocs.push({ id: `url-${i}`, type: 'url', value: url, riskLevel: 'malicious' }));
          }
          if (rawIocs.domains && Array.isArray(rawIocs.domains)) {
            rawIocs.domains.forEach((d: string, i: number) => iocs.push({ id: `domain-${i}`, type: 'domain', value: d, riskLevel: 'suspicious' }));
          }
          if (rawIocs.ips && Array.isArray(rawIocs.ips)) {
            rawIocs.ips.forEach((ip: string, i: number) => iocs.push({ id: `ip-${i}`, type: 'ip', value: ip, riskLevel: 'malicious' }));
          }
          if (rawIocs.emails && Array.isArray(rawIocs.emails)) {
            rawIocs.emails.forEach((e: string, i: number) => iocs.push({ id: `email-${i}`, type: 'email', value: e, riskLevel: 'suspicious' }));
          }
          if (rawIocs.sha256 && typeof rawIocs.sha256 === 'string') {
            rawIocs.sha256.forEach((h: string, i: number) => iocs.push({ id: `hash-${i}`, type: 'hash', value: h, riskLevel: 'malicious' }));
          }
          if (rawIocs.filenames && Array.isArray(rawIocs.filenames)) {
            rawIocs.filenames.forEach((f: string, i: number) => iocs.push({ id: `file-${i}`, type: 'attachment', value: f, riskLevel: 'malicious' }));
          }

          const mapped = {
            id: fullResult.id,
            verdict: (fullResult.verdict || 'suspicious').toLowerCase(),
            riskScore: fullResult.riskScore ?? 0,
            confidence: 60,
            confidenceLabel: 'Medium',
            aiSummary: fullResult.aiSummary || 'Analysis complete.',
            emailInfo: {
              sender: fullResult.sender || '',
              recipient: fullResult.recipient || '',
              subject: fullResult.subject || '',
              date: fullResult.createdAt || new Date().toISOString(),
              messageId: '',
              replyTo: '',
              returnPath: '',
              spf: '',
              dkim: '',
              dmarc: '',
            },
            threatIntel: Array.isArray(fullResult.threatIntel) ? fullResult.threatIntel : [],
            iocs,
            mitreTechniques: Array.isArray(fullResult.mitreTechniques) ? fullResult.mitreTechniques : [],
            recommendations: Array.isArray(fullResult.recommendations) ? fullResult.recommendations : [],
            attachments: Array.isArray(fullResult.attachments) ? fullResult.attachments : [],
            rawHeaders: fullResult.rawHeaders || '',
            timeline: Array.isArray(fullResult.timeline) ? fullResult.timeline : [],
            status: 'completed',
            createdAt: fullResult.createdAt || new Date().toISOString(),
          };

          console.log('Fetched full investigation from DB:', mapped);
          setState({ progress: 100, stage: 'done' });
          push('success', 'Analysis complete. Opening report...');
          setTimeout(() => navigate(`/analysis/${mapped.id}`, { state: { result: mapped } }), 500);
          return;
        }
      }

      // Fallback: use whatever the webhook returned
      setState({ progress: 100, stage: 'done' });
      push('success', 'Analysis complete. Opening report...');
      setTimeout(() => navigate(`/analysis/${result.id}`, { state: { result } }), 500);
    } catch (err) {
      console.error('Analysis failed:', err);
      setState({ progress: 0, stage: 'error', error: 'Upload failed. Check your backend URL in Settings.' });
      push('error', 'Could not reach the n8n webhook.');
    }
  };

  const reset = () => {
    setFile(null);
    setState({ progress: 0, stage: 'idle' });
  };

  return (
    <Layout title="Analyze Email" subtitle="Upload a .eml file for AI-powered phishing analysis">
      <div className="max-w-2xl mx-auto">
        {!file ? (
          <Dropzone onFileSelected={setFile} />
        ) : (
          <div className="space-y-4">
            <UploadProgress file={file} state={state} onCancel={reset} />

            {state.stage === 'idle' && (
              <div className="flex gap-3">
                <Button onClick={handleAnalyze} className="flex-1">
                  <ScanSearch size={16} />
                  Analyze Email
                </Button>
                <Button variant="outline" onClick={reset}>
                  Choose a different file
                </Button>
              </div>
            )}

            {state.stage === 'error' && (
              <div className="flex gap-3">
                <Button onClick={handleAnalyze} className="flex-1">Retry</Button>
                <Button variant="outline" onClick={reset}>Cancel</Button>
              </div>
            )}
          </div>
        )}
      </div>
    </Layout>
  );
}
