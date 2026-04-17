
export enum ThreatLevel {
  LOW = 'LOW',
  MEDIUM = 'MEDIUM',
  HIGH = 'HIGH',
  CRITICAL = 'CRITICAL'
}

export interface SecurityEvent {
  id: string;
  timestamp: string;
  sourceIp: string;
  targetEndpoint: string;
  eventType: string;
  severity: ThreatLevel;
  description: string;
}

export interface AnalysisResult {
  summary: string;
  threatsIdentified: {
    type: string;
    description: string;
    mitigation: string;
    severity: ThreatLevel;
  }[];
  complianceStatus: {
    standard: string;
    status: 'PASS' | 'FAIL' | 'WARNING';
    notes: string;
  }[];
  score: number;
}

export interface Vulnerability {
  cveId: string;
  title: string;
  description: string;
  remediation: string;
  cvssScore: number;
}

export type ViewState = 'DASHBOARD' | 'LOG_ANALYZER' | 'CODE_AUDIT' | 'NETWORK_GRAPH' | 'CVE_LOOKUP';
