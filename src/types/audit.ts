export type AuditMode = 'all' | 'security' | 'user';
export type AiMode = 'agent' | 'api' | 'none';
export type AiProviderName = 'gemini' | 'openai' | 'anthropic' | 'ollama';
export type CheckStatus = 'PASS' | 'WARN' | 'FAIL' | 'MANUAL_CHECK';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type ViewportName = 'desktop' | 'mobile';

export type ChecklistCategory =
  | 'auth_session'
  | 'authorization_integrity'
  | 'secrets_files'
  | 'network_infrastructure'
  | 'performance_ux'
  | 'operations_dependencies';

export interface ChecklistFinding {
  pointNumber: number;
  id: string;
  title: string;
  category: ChecklistCategory;
  status: CheckStatus;
  severity: Severity;
  source: 'runtime' | 'sast' | 'sca' | 'ux_runtime' | 'manual';
  summary: string;
  evidence: string[];
  remediation: string;
}

export interface ApiEndpointConfig {
  name: string;
  path: string;
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  requiresAuth: boolean;
  isAuthEndpoint?: boolean;
  headers?: Record<string, string>;
  testInvalidPayload?: Record<string, unknown>;
}

export type UserStepAction =
  | {
      action: 'goto';
      url: string;
      description?: string;
    }
  | {
      action: 'click';
      selector: string;
      description?: string;
    }
  | {
      action: 'fill';
      selector: string;
      value: string;
      sensitive?: boolean;
      description?: string;
    }
  | {
      action: 'press';
      selector: string;
      key: string;
      description?: string;
    }
  | {
      action: 'wait';
      ms?: number;
      selector?: string;
      description?: string;
    }
  | {
      action: 'assertText';
      selector?: string;
      text: string;
      description?: string;
    };

export interface UserScenarioConfig {
  name: string;
  steps: UserStepAction[];
}

export interface ImageThresholds {
  maxFileSizeKb: number;
  maxOversizeRatio: number;
  requireModernFormatAboveKb: number;
}

export interface PerformanceThresholds {
  maxLcpMs: number;
  maxCls: number;
  maxApiResponseMs: number;
  maxJsonPayloadKb: number;
}

export interface AuditConfig {
  targetUrl: string;
  sourceDir?: string;
  mode: AuditMode;
  aiMode: AiMode;
  aiProvider: AiProviderName;
  aiModel?: string;
  allowLocalTargets: boolean;
  viewports: ViewportName[];
  apiEndpoints: ApiEndpointConfig[];
  userScenarios: UserScenarioConfig[];
  imageThresholds: ImageThresholds;
  performanceThresholds: PerformanceThresholds;
  reportsDir: string;
  failOnCritical: boolean;
  skipPdf: boolean;
}

export interface RuntimeMetadata {
  initialUrl: string;
  finalUrl: string;
  statusCode: number;
  usesHttps: boolean;
  redirectedFromHttpToHttps: boolean | null;
  responseHeaders: Record<string, string>;
  contentType: string;
}

export interface SecurityAuditResult {
  runId: string;
  targetUrl: string;
  sourceDir?: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  score: number;
  counts: {
    pass: number;
    warn: number;
    fail: number;
    manual: number;
  };
  sastEnabled: boolean;
  scaExecuted: boolean;
  runtimeMetadata: RuntimeMetadata;
  findings: ChecklistFinding[];
}

export interface ImageFinding {
  src: string;
  pageUrl: string;
  viewport: ViewportName;
  format: string;
  fileSizeKb: number | null;
  naturalWidth: number;
  naturalHeight: number;
  renderedWidth: number;
  renderedHeight: number;
  oversizeRatio: number;
  isAboveTheFold: boolean;
  loadingAttr: string | null;
  hasAlt: boolean;
  altText: string;
  isBroken: boolean;
  issues: string[];
  severity: Severity;
}

export interface StepExecutionLog {
  scenarioName: string;
  viewport: ViewportName;
  stepIndex: number;
  action: string;
  description: string;
  status: 'passed' | 'failed';
  durationMs: number;
  url: string;
  error?: string;
  screenshotRelativePath?: string;
}

export interface SlowRequestFinding {
  url: string;
  method: string;
  durationMs: number;
  status: number;
}

export interface LargeJsonPayloadFinding {
  url: string;
  method: string;
  sizeKb: number;
  arrayLength?: number;
}

export interface PagePerformanceMetrics {
  pageUrl: string;
  viewport: ViewportName;
  ttfbMs: number | null;
  domContentLoadedMs: number | null;
  loadMs: number | null;
  lcpMs: number | null;
  cls: number | null;
  hasSkeletonIndicator: boolean;
  totalTransferKb: number;
  slowRequests: SlowRequestFinding[];
  unpaginatedLargeResponses: LargeJsonPayloadFinding[];
}

export interface A11yViolation {
  id: string;
  impact: string;
  description: string;
  help: string;
  helpUrl: string;
  nodesCount: number;
  pageUrl: string;
  viewport: ViewportName;
}

export interface ScreenshotEvidence {
  absolutePath: string;
  relativePath: string;
  viewport: ViewportName;
  label: string;
  pageUrl: string;
  mimeType: 'image/webp' | 'image/jpeg' | 'image/png';
}

export interface UserAuditResult {
  runId: string;
  targetUrl: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  score: number;
  viewportsTested: ViewportName[];
  steps: StepExecutionLog[];
  consoleErrors: Array<{
    pageUrl: string;
    viewport: ViewportName;
    type: string;
    text: string;
  }>;
  failedRequests: Array<{
    pageUrl: string;
    viewport: ViewportName;
    url: string;
    method: string;
    status: string;
  }>;
  imageAudit: {
    totalImages: number;
    heavyImagesCount: number;
    nonModernFormatCount: number;
    oversizedCount: number;
    missingLazyCount: number;
    heroLazyCount: number;
    brokenCount: number;
    missingAltCount: number;
    totalImageTransferKb: number;
    findings: ImageFinding[];
  };
  performance: PagePerformanceMetrics[];
  accessibility: {
    totalViolations: number;
    violations: A11yViolation[];
  };
  screenshots: ScreenshotEvidence[];
  uxChecklistFindings: ChecklistFinding[];
}

export interface NarrativeIssue {
  title: string;
  severity: Severity;
  detail: string;
  recommendation: string;
}

export interface AiNarrative {
  generatedBy: string;
  executiveSummary: string;
  whatIsGood: string[];
  whatIsLackingOrRisky: NarrativeIssue[];
  manualVerificationNotes: string[];
  prioritizedActionPlan: string[];
}

export interface RunArtifacts {
  runId: string;
  runDir: string;
  rawDir: string;
  securityReportPaths?: {
    md: string;
    html: string;
    pdf?: string;
  };
  userReportPaths?: {
    md: string;
    html: string;
    pdf?: string;
  };
  agentPromptPaths?: {
    securityPrompt?: string;
    userPrompt?: string;
  };
}
