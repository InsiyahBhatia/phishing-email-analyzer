import type { ButtonHTMLAttributes } from 'react';
import { cn } from '@/utils/cn';

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'ghost' | 'outline';
  size?: 'sm' | 'md';
}

export function Button({ className, variant = 'primary', size = 'md', ...props }: ButtonProps) {
  const base = 'inline-flex items-center justify-center gap-2 rounded-lg font-medium transition-all duration-200 disabled:opacity-50 disabled:pointer-events-none';
  const sizes = { sm: 'px-3 py-1.5 text-sm', md: 'px-4 py-2 text-sm' };
  const variants = {
    primary: 'bg-emerald-500 text-white hover:bg-emerald-600',
    ghost: 'text-zinc-400 hover:text-white hover:bg-white/[0.05]',
    outline: 'border border-white/[0.06] text-white hover:bg-white/[0.03]',
  };
  return <button className={cn(base, sizes[size], variants[variant], className)} {...props} />;
}
