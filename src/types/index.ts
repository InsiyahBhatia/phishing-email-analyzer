// Core domain types for PhishScope AI.
// These interfaces define the contract with the n8n backend webhook response.

export type Verdict = 'safe' | 'suspicious' | 'malicious';

export type InvestigationStatus =
  | 'uploaded'
  | 'parsing'
  | 'threat_intel'
  | 'ai_analysis'
  | 'completed'
  | 'failed';

export interface EmailHeaderInfo {
  sender: string;
  recipient: string;
  subject: string;
  replyTo?: string;
  returnPath?: string;
  date: string; // ISO string
  messageId: string;
  spf?: string;
  dkim?: string;
  dmarc?: string;
}

export interface ThreatIntelSource {
  source: 'VirusTotal' | 'AbuseIPDB' | 'AlienVault OTX' | string;
  detectionCount: number;
  totalEngines?: number;
  reputation: number | string; // -100 to 100, or label like "Malicious"/"Clean"
  confidence: number; // 0-100
  threatCategory: string;
  lastAnalyzed?: string;
  checked?: string; // the IOC that was looked up (domain / IP / URL host)
  pulseCount?: number; // OTX pulse count
  abuseConfidenceScore?: number; // AbuseIPDB 0-100
  error?: string;
}

export interface IOC {
  id?: string;
  type?: string;
  value?: string | Record<string, unknown>;
  riskLevel?: string;
  context?: string;
}

export interface MitreTechnique {
  id: string; // e.g. T1566.001
  name: string;
  tactic: string;
  description: string;
}

export interface EmailAttachment {
  filename: string;
  type: string;
  size: string; // human readable, e.g. "245 KB"
  sha256: string;
}

export interface TimelineEvent {
  stage: InvestigationStatus;
  label: string;
  timestamp: string | null; // null = not yet reached
  durationMs?: number;
}

export interface AnalysisResult {
  id: string;
  verdict: Verdict;
  riskScore: number; // 0-100
  confidence: number; // 0-100
  confidenceLabel?: string; // Low, Medium, High
  aiSummary: string; // markdown
  emailInfo: EmailHeaderInfo;
  threatIntel: ThreatIntelSource[];
  iocs: IOC[];
  mitreTechniques: MitreTechnique[];
  recommendations: string[];
  attachments: EmailAttachment[];
  rawHeaders: string;
  timeline: TimelineEvent[];
  status: InvestigationStatus;
  createdAt: string;
}

export interface InvestigationSummary {
  id: string;
  date: string;
  subject: string;
  sender: string;
  verdict: Verdict;
  riskScore: number;
  status: InvestigationStatus;
}

export interface DashboardStats {
  totalInvestigations: number;
  malicious: number;
  suspicious: number;
  safe: number;
  averageRiskScore: number;
  riskDistribution: { bucket: string; count: number }[];
  verdictBreakdown: { verdict: Verdict; count: number }[];
  mitreFrequency: { techniqueId: string; techniqueName: string; count: number }[];
  iocStats: { type: string; count: number }[];
  recent: InvestigationSummary[];
}

export interface AppSettings {
  backendUrl: string;
  webhookEndpoint: string;
  apiTimeoutMs: number;
  theme: 'dark' | 'light';
}

export interface UploadProgressState {
  progress: number; // 0-100
  stage: 'idle' | 'uploading' | 'processing' | 'done' | 'error';
  error?: string;
}
