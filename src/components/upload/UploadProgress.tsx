import { FileText, X } from 'lucide-react';
import type { UploadProgressState } from '@/types';

function formatSize(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
}

const STAGE_LABEL: Record<UploadProgressState['stage'], string> = {
  idle: '',
  uploading: 'Uploading to n8n webhook...',
  processing: 'Analyzing headers, threat intel & AI reasoning...',
  done: 'Analysis complete',
  error: 'Something went wrong',
};

export function UploadProgress({
  file,
  state,
  onCancel,
}: {
  file: File;
  state: UploadProgressState;
  onCancel: () => void;
}) {
  return (
    <div className="rounded-xl border border-white/[0.06] bg-[#0B1120] p-5">
      <div className="flex items-start justify-between mb-4">
        <div className="flex items-center gap-3">
          <div className="h-10 w-10 rounded-lg bg-emerald-500/10 flex items-center justify-center">
            <FileText size={18} className="text-emerald-500" />
          </div>
          <div>
            <p className="text-sm font-medium text-white font-mono">{file.name}</p>
            <p className="text-xs text-zinc-500">{formatSize(file.size)}</p>
          </div>
        </div>
        {state.stage !== 'done' && (
          <button onClick={onCancel} className="text-zinc-500 hover:text-white transition-colors">
            <X size={16} />
          </button>
        )}
      </div>

      <div className="h-1.5 w-full rounded-full bg-white/[0.06] overflow-hidden mb-2">
        <div
          className="h-full rounded-full bg-emerald-500 transition-all duration-300"
          style={{ width: `${state.progress}%` }}
        />
      </div>
      <div className="flex items-center justify-between">
        <p className="text-xs text-zinc-400 font-mono">{STAGE_LABEL[state.stage]}</p>
        <p className="text-xs font-mono text-zinc-500">{state.progress}%</p>
      </div>
    </div>
  );
}
