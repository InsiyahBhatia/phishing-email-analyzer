import { useState } from 'react';
import { Copy, Check } from 'lucide-react';
import { useToast } from '@/context/ToastContext';

export function CopyButton({ value, label = 'Value' }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const { push } = useToast();

  const handleCopy = async () => {
    await navigator.clipboard.writeText(value);
    setCopied(true);
    push('success', `${label} copied to clipboard`);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <button
      onClick={handleCopy}
      className="text-zinc-500 hover:text-emerald-500 transition-colors shrink-0"
      aria-label={`Copy ${label}`}
    >
      {copied ? <Check size={14} className="text-emerald-500" /> : <Copy size={14} />}
    </button>
  );
}
