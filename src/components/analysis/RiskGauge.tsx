import { motion } from 'framer-motion';

export function RiskGauge({ score }: { score: number }) {
  const radius = 64;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;
  
  const color = score >= 70 ? '#ef4444' : score >= 40 ? '#f59e0b' : '#10b981';

  return (
    <div className="relative rounded-xl border border-white/[0.06] bg-[#0B1120] p-6 flex flex-col items-center justify-center">
      <p className="text-[10px] font-semibold text-zinc-500 uppercase tracking-widest mb-4 self-start">Risk Score</p>
      <div className="relative h-40 w-40">
        <svg className="h-40 w-40 -rotate-90">
          <circle cx="80" cy="80" r={radius} stroke="rgba(255,255,255,0.06)" strokeWidth="10" fill="none" />
          <motion.circle
            cx="80"
            cy="80"
            r={radius}
            stroke={color}
            strokeWidth="10"
            fill="none"
            strokeLinecap="round"
            strokeDasharray={circumference}
            initial={{ strokeDashoffset: circumference }}
            animate={{ strokeDashoffset: offset }}
            transition={{ duration: 1, ease: 'easeOut' }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-4xl font-bold font-mono" style={{ color }}>{score}%</span>
          <span className="text-[10px] text-zinc-500 uppercase tracking-widest mt-1">Risk</span>
        </div>
      </div>
    </div>
  );
}
