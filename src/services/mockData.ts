import type {
  AnalysisResult,
  DashboardStats,
  InvestigationSummary,
  Verdict,
} from '@/types';

const SUBJECTS = [
  'Urgent: Your account will be suspended',
  'Invoice #4471 overdue - action required',
  'IT Notice: Password expires today',
  'Re: Wire transfer confirmation',
  'You have a new secure document',
  'Zoom Meeting Invitation - Q3 Review',
  'Package delivery failed - reschedule now',
  'Payroll update requires verification',
];

const SENDERS = [
  'it-support@secure-verify-portal.com',
  'billing@invoice-notify.net',
  'no-reply@microsoft-alerts.co',
  'accounts@wiretransfer-desk.com',
  'admin@docusign-share.info',
  'hr@payroll-verification.org',
];

function rand<T>(arr: T[]): T {
  return arr[Math.floor(Math.random() * arr.length)];
}

function randInt(min: number, max: number) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function verdictFromScore(score: number): Verdict {
  if (score >= 70) return 'malicious';
  if (score >= 35) return 'suspicious';
  return 'safe';
}

export function generateInvestigationSummaries(count: number): InvestigationSummary[] {
  return Array.from({ length: count }).map((_, i) => {
    const riskScore = randInt(2, 98);
    const daysAgo = randInt(0, 29);
    const date = new Date(Date.now() - daysAgo * 86400000 - randInt(0, 86400000));
    return {
      id: `INV-${(10432 - i).toString()}`,
      date: date.toISOString(),
      subject: rand(SUBJECTS),
      sender: rand(SENDERS),
      verdict: verdictFromScore(riskScore),
      riskScore,
      status: 'completed',
    };
  });
}

export function generateDashboardStats(): DashboardStats {
  const recent = generateInvestigationSummaries(12).sort(
    (a, b) => new Date(b.date).getTime() - new Date(a.date).getTime()
  );

  const all = generateInvestigationSummaries(247);
  const malicious = all.filter((i) => i.verdict === 'malicious').length;
  const suspicious = all.filter((i) => i.verdict === 'suspicious').length;
  const safe = all.length - malicious - suspicious;
  const averageRiskScore = Math.round(
    all.reduce((sum, i) => sum + i.riskScore, 0) / all.length
  );

  const buckets = ['0-20', '21-40', '41-60', '61-80', '81-100'];
  const riskDistribution = buckets.map((bucket) => {
    const [lo, hi] = bucket.split('-').map(Number);
    return { bucket, count: all.filter((i) => i.riskScore >= lo && i.riskScore <= hi).length };
  });

  const mitreFrequency = [
    { techniqueId: 'T1566.001', techniqueName: 'Spearphishing Attachment', count: 58 },
    { techniqueId: 'T1566.002', techniqueName: 'Spearphishing Link', count: 91 },
    { techniqueId: 'T1204.002', techniqueName: 'Malicious File', count: 34 },
    { techniqueId: 'T1598.003', techniqueName: 'Spearphishing for Info', count: 22 },
    { techniqueId: 'T1036.005', techniqueName: 'Match Legitimate Name', count: 41 },
    { techniqueId: 'T1114.001', techniqueName: 'Local Email Collection', count: 12 },
  ];

  const iocStats = [
    { type: 'URLs', count: 312 },
    { type: 'Domains', count: 158 },
    { type: 'IPs', count: 96 },
    { type: 'Hashes', count: 74 },
    { type: 'Attachments', count: 43 },
  ];

  return {
    totalInvestigations: all.length,
    malicious,
    suspicious,
    safe,
    averageRiskScore,
    riskDistribution,
    verdictBreakdown: [
      { verdict: 'malicious', count: malicious },
      { verdict: 'suspicious', count: suspicious },
      { verdict: 'safe', count: safe },
    ],
    mitreFrequency,
    iocStats,
    recent,
  };
}

export function generateAnalysisResult(filename = 'suspicious_invoice.eml'): AnalysisResult {
  const riskScore = randInt(55, 97);
  const verdict = verdictFromScore(riskScore);
  const sender = rand(SENDERS);
  const subject = rand(SUBJECTS);
  const now = Date.now();

  return {
    id: `INV-${randInt(10000, 10999)}`,
    verdict,
    riskScore,
    confidence: randInt(82, 99),
    aiSummary: `**Verdict: ${verdict.toUpperCase()}**\n\nThis email impersonates an internal IT notification to pressure the recipient into urgent action. The sender domain \`${sender.split('@')[1]}\` was registered recently and does not match the organization's legitimate mail infrastructure.\n\nKey indicators:\n- Display name spoofing of a trusted brand\n- Urgency and fear-based language ("account suspended", "action required")\n- Embedded link redirects through a URL shortener to a credential-harvesting page\n- SPF/DKIM alignment failure on the sending domain\n\nThe attached file exhibits characteristics consistent with a credential phishing kit landing page rather than a legitimate document viewer. Recommend containment and user notification.`,
    emailInfo: {
      sender,
      recipient: 'employee@somaiya-corp-demo.com',
      subject,
      replyTo: `reply-collect@${sender.split('@')[1]}`,
      returnPath: `bounce@${sender.split('@')[1]}`,
      date: new Date(now - 3600_000).toISOString(),
      messageId: `<${randInt(100000, 999999)}.${randInt(1000, 9999)}@${sender.split('@')[1]}>`,
    },
    threatIntel: [
      {
        source: 'VirusTotal',
        detectionCount: randInt(28, 61),
        totalEngines: 94,
        reputation: -randInt(40, 90),
        confidence: randInt(85, 99),
        threatCategory: 'Phishing',
        lastAnalyzed: new Date(now - 7200_000).toISOString(),
      },
      {
        source: 'AbuseIPDB',
        detectionCount: randInt(3, 25),
        reputation: randInt(60, 100),
        confidence: randInt(70, 96),
        threatCategory: 'Credential Harvesting',
        lastAnalyzed: new Date(now - 10800_000).toISOString(),
      },
      {
        source: 'AlienVault OTX',
        detectionCount: randInt(2, 14),
        reputation: randInt(50, 95),
        confidence: randInt(65, 92),
        threatCategory: 'Phishing Infrastructure',
        lastAnalyzed: new Date(now - 5400_000).toISOString(),
      },
    ],
    iocs: [
      { id: 'ioc-1', type: 'url', value: `hxxps://secure-verify-portal[.]com/reset?id=8842`, riskLevel: 'malicious', context: 'Credential harvesting landing page' },
      { id: 'ioc-2', type: 'domain', value: 'secure-verify-portal.com', riskLevel: 'malicious', context: 'Registered 4 days ago' },
      { id: 'ioc-3', type: 'ip', value: '185.220.101.47', riskLevel: 'suspicious', context: 'Known VPS hosting, prior abuse reports' },
      { id: 'ioc-4', type: 'hash', value: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85', riskLevel: 'malicious', context: 'Matches known phishing kit' },
      { id: 'ioc-5', type: 'attachment', value: 'account_verification.html', riskLevel: 'malicious', context: 'HTML smuggling payload' },
    ],
    mitreTechniques: [
      { id: 'T1566.002', name: 'Spearphishing Link', tactic: 'Initial Access', description: 'Adversaries send phishing emails containing a malicious link designed to steal credentials or deliver payloads.' },
      { id: 'T1036.005', name: 'Match Legitimate Name or Location', tactic: 'Defense Evasion', description: 'The sender domain and display name closely mimic a legitimate internal IT identity to evade user suspicion.' },
      { id: 'T1598.003', name: 'Spearphishing for Information', tactic: 'Reconnaissance', description: 'The email is crafted to harvest credentials that can be used for further access or reconnaissance.' },
    ],
    recommendations: [
      'Block sender domain at the mail gateway',
      'Block malicious URL and associated redirect chain',
      'Quarantine this email and any similar messages across all mailboxes',
      'Force password reset for the affected recipient',
      'Review authentication logs for anomalous sign-ins from the recipient account',
      'Notify the recipient and provide phishing awareness guidance',
    ],
    attachments: [
      { filename: 'account_verification.html', type: 'text/html', size: '38 KB', sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85' },
    ],
    rawHeaders: `Return-Path: <bounce@${sender.split('@')[1]}>\nDelivered-To: employee@somaiya-corp-demo.com\nReceived: from mail-relay-07.${sender.split('@')[1]} (unknown [185.220.101.47])\n\tby mx.somaiya-corp-demo.com with ESMTPS id 7f3a9c2;\n\t${new Date().toUTCString()}\nAuthentication-Results: mx.somaiya-corp-demo.com;\n\tspf=fail smtp.mailfrom=${sender.split('@')[1]};\n\tdkim=fail header.d=${sender.split('@')[1]};\n\tdmarc=fail\nFrom: "IT Support" <${sender}>\nReply-To: reply-collect@${sender.split('@')[1]}\nTo: employee@somaiya-corp-demo.com\nSubject: ${subject}\nDate: ${new Date().toUTCString()}\nMessage-ID: <${randInt(100000, 999999)}@${sender.split('@')[1]}>\nContent-Type: multipart/mixed; boundary="000000000000a1b2c3"`,
    timeline: [
      { stage: 'uploaded', label: 'Email uploaded', timestamp: new Date(now - 42000).toISOString(), durationMs: 400 },
      { stage: 'parsing', label: 'Headers & body parsed', timestamp: new Date(now - 38000).toISOString(), durationMs: 1200 },
      { stage: 'threat_intel', label: 'Threat intelligence enrichment', timestamp: new Date(now - 30000).toISOString(), durationMs: 6400 },
      { stage: 'ai_analysis', label: 'AI analysis & MITRE mapping', timestamp: new Date(now - 12000).toISOString(), durationMs: 8100 },
      { stage: 'completed', label: 'Investigation completed', timestamp: new Date(now - 2000).toISOString(), durationMs: 300 },
    ],
    status: 'completed',
    createdAt: new Date(now).toISOString(),
  };
}
