import { useEffect, useState } from 'react';
import { Layout } from '@/components/layout/Layout';
import { StatCard } from '@/components/dashboard/StatCard';
import { RiskDistributionChart } from '@/components/dashboard/RiskDistributionChart';
import { VerdictPieChart } from '@/components/dashboard/VerdictPieChart';
import { MitreFrequencyChart } from '@/components/dashboard/MitreFrequencyChart';
import { IocStatsList, TopIocChart } from '@/components/dashboard/IocStatsChart';
import { RecentTable } from '@/components/dashboard/RecentTable';
import { ThreatIntelSummary } from '@/components/dashboard/ThreatIntelSummary';
import { Skeleton } from '@/components/ui/Skeleton';
import { BackgroundBeams } from '@/components/ui/BackgroundBeams';
import { fetchDashboardStats } from '@/services/api';
import type { DashboardStats } from '@/types';
import { FileText, ShieldAlert, AlertTriangle, CheckCircle, LineChart } from 'lucide-react';

export default function Dashboard() {
  const [stats, setStats] = useState<DashboardStats | null>(null);

  useEffect(() => {
    fetchDashboardStats().then(setStats);
  }, []);

  if (!stats) {
    return (
      <Layout title="Dashboard" subtitle="Overview of email threat investigations">
        <div className="relative min-h-screen">
          <BackgroundBeams />
          <div className="relative z-10">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4 mb-6">
              {Array.from({ length: 5 }).map((_, i) => (
                <Skeleton key={i} className="h-32" />
              ))}
            </div>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-6">
              <Skeleton className="h-[300px]" />
              <Skeleton className="h-[300px]" />
            </div>
          </div>
        </div>
      </Layout>
    );
  }

  return (
    <Layout title="Dashboard" subtitle="Overview of email threat investigations">
      <div className="relative min-h-screen">
        <BackgroundBeams />
        <div className="relative z-10 space-y-4">
          
          {/* ROW 1: Stat Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
            <StatCard 
              label="Total Investigations" 
              value={stats.totalInvestigations} 
              tone="default" 
              trend={`${stats.totalInvestigations} total`} 
              trendDirection="up"
              icon={<FileText size={20} />} 
              delay={0} 
            />
            <StatCard 
              label="Malicious" 
              value={stats.malicious} 
              tone="critical" 
              trend={`${Math.round((stats.malicious / (stats.totalInvestigations || 1)) * 100)}%`}
              trendDirection="up"
              icon={<ShieldAlert size={20} />} 
              delay={0.05} 
            />
            <StatCard 
              label="Suspicious" 
              value={stats.suspicious} 
              tone="warning" 
              trend={`${Math.round((stats.suspicious / (stats.totalInvestigations || 1)) * 100)}%`}
              trendDirection="down"
              icon={<AlertTriangle size={20} />} 
              delay={0.1} 
            />
            <StatCard 
              label="Safe" 
              value={stats.safe} 
              tone="success" 
              trend={`${Math.round((stats.safe / (stats.totalInvestigations || 1)) * 100)}%`}
              trendDirection="flat"
              icon={<CheckCircle size={20} />} 
              delay={0.15} 
            />
            <StatCard 
              label="Avg Risk Score" 
              value={<>{stats.averageRiskScore} <span className="text-sm font-normal text-zinc-300">/ 100</span></>} 
              tone="primary" 
              trend="Avg risk"
              trendDirection="up"
              icon={<LineChart size={20} />} 
              delay={0.2} 
            />
          </div>

          {/* ROW 2: Distribution & Breakdown */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <RiskDistributionChart data={stats.riskDistribution || []} />
            <VerdictPieChart data={stats.verdictBreakdown || []} />
          </div>

          {/* ROW 3: MITRE, IOC Stats, Top IOCs */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <MitreFrequencyChart data={stats.mitreFrequency || []} />
            <IocStatsList data={stats.iocStats || []} />
            <TopIocChart data={stats.iocStats || []} />
          </div>

          {/* ROW 4: Recent Table & Threat Intel */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <RecentTable rows={stats.recent || []} />
            <ThreatIntelSummary />
          </div>
          
        </div>
      </div>
    </Layout>
  );
}
