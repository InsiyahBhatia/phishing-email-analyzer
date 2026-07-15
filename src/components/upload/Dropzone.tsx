import { useCallback, useRef, useState } from 'react';
import { UploadCloud, FileWarning } from 'lucide-react';
import { cn } from '@/utils/cn';

export function Dropzone({
  onFileSelected,
  disabled,
}: {
  onFileSelected: (file: File) => void;
  disabled?: boolean;
}) {
  const [isDragging, setIsDragging] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const validateAndSet = useCallback(
    (file: File | undefined) => {
      if (!file) return;
      if (!file.name.toLowerCase().endsWith('.eml')) {
        setError('Only .eml files are supported.');
        return;
      }
      setError(null);
      onFileSelected(file);
    },
    [onFileSelected]
  );

  return (
    <div>
      <div
        onDragOver={(e) => {
          e.preventDefault();
          if (!disabled) setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setIsDragging(false);
          if (!disabled) validateAndSet(e.dataTransfer.files?.[0]);
        }}
        onClick={() => !disabled && inputRef.current?.click()}
        className={cn(
          'relative overflow-hidden rounded-2xl border-2 border-dashed bg-[#0B1120] flex flex-col items-center justify-center text-center px-6 py-20 cursor-pointer transition-all duration-200',
          isDragging ? 'border-emerald-500 bg-emerald-500/[0.02]' : 'border-white/[0.06] hover:border-emerald-500/30 hover:bg-emerald-500/[0.02]',
          disabled && 'opacity-60 pointer-events-none'
        )}
      >
        <div className={cn(
          'h-16 w-16 rounded-2xl flex items-center justify-center mb-5 transition-colors',
          isDragging ? 'bg-emerald-500/20' : 'bg-white/[0.03]'
        )}>
          <UploadCloud size={28} className={isDragging ? 'text-emerald-500' : 'text-zinc-500'} />
        </div>
        
        <p className="text-base font-semibold text-white mb-1">
          {isDragging ? 'Drop the email to analyze' : 'Drag & drop a .eml file here'}
        </p>
        <p className="text-sm text-zinc-500 mb-5">or click to browse from your computer</p>
        
        <span className="inline-flex items-center rounded-lg border border-white/[0.06] bg-white/[0.02] px-4 py-1.5 text-xs font-medium text-zinc-400 font-mono">
          .eml
        </span>
        
        <input
          ref={inputRef}
          type="file"
          accept=".eml"
          className="hidden"
          onChange={(e) => validateAndSet(e.target.files?.[0])}
        />
      </div>

      {error && (
        <div className="mt-3 flex items-center gap-2 text-sm text-red-400 bg-red-500/10 border border-red-500/20 rounded-lg px-4 py-2.5">
          <FileWarning size={15} />
          {error}
        </div>
      )}
    </div>
  );
}
