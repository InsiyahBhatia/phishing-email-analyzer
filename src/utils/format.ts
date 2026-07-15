import type { Verdict } from '@/types';

export function verdictColor(verdict: Verdict) {
  switch (verdict) {
    case 'malicious':
      return {
        text: 'text-critical',
        bg: 'bg-critical-soft',
        border: 'border-critical/40',
        dot: 'bg-critical',
        hex: '#EF4444',
      };
    case 'suspicious':
      return {
        text: 'text-warning',
        bg: 'bg-warning-soft',
        border: 'border-warning/40',
        dot: 'bg-warning',
        hex: '#F59E0B',
      };
    case 'safe':
    default:
      return {
        text: 'text-success',
        bg: 'bg-success-soft',
        border: 'border-success/40',
        dot: 'bg-success',
        hex: '#10B981',
      };
  }
}

export function riskColor(score: number) {
  if (score >= 70) return '#EF4444';
  if (score >= 35) return '#F59E0B';
  return '#10B981';
}

export function formatDate(iso: string) {
  return new Date(iso).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function relativeTime(iso: string) {
  const diff = Date.now() - new Date(iso).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}
