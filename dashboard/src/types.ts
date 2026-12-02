import type { RiskAssessment } from './risk';

export type Action = 'ALLOW' | 'MASK' | 'BLOCK' | 'HOLD' | 'PENDING';
export type Outcome = 'UPSTREAM_RESPONDED' | 'UPSTREAM_UNCONFIRMED' | 'NOT_FORWARDED' | 'PENDING' | 'BROWSER_ONLY';
export type AnalysisStatus = 'success' | 'partial' | 'failed';

export interface Overview {
  total_requests: number;
  decisions: Record<Action, number>;
  transmissions: Record<Outcome, number>;
  analysis_gaps: number;
  recent_activity: Array<{ request_id: string; created_at: string; action: Action | null; transmission_status: Outcome; destination_id: string }>;
  demo: boolean;
}

export interface RequestRow {
  combination_risk?: boolean;
  source?: 'engine' | 'chrome_extension' | ServerDecision['source'];
  browser_action?: Action | null;
  browser_reason?: string | null;
  browser_provider?: string | null;
  browser_observation_id?: string | null;
  decision_request_id?: string | null;
  request_id: string;
  created_at: string;
  principal_id: string | null;
  session_id: string | null;
  destination_id: string | null;
  analysis_status: AnalysisStatus | null;
  action: Action | null;
  reason_code: string | null;
  transmission_status: Outcome | null;
  original_grade: string | null;
  effective_grade: string | null;
}

export interface RequestPage { items: RequestRow[]; total: number; limit: number; offset: number }
export interface SourceSpan { input_id: string; start: number; end: number }
export interface Mention { mention_id: string; entity_type: string; source_span: SourceSpan }
export interface Entity { entity_id: string; entity_type: string; mention_ids: string[]; identifiers: Array<{ namespace: string; value: string; issuer?: string | null }> }
export interface Statement {
  statement_id: string;
  subject: { kind: 'entity'; entity_id: string };
  predicate: string;
  object: { kind: 'entity'; entity_id: string } | { kind: 'literal'; datatype: string; value: string | number | bigint | boolean };
  polarity: string;
  certainty: string;
  is_hypothetical: boolean;
  origin: string;
  source_spans: SourceSpan[];
  derived_from: string[];
}
export interface AnalysisResult {
  schema_version: string;
  input: { input_id: string; text: string; context: { request_id: string; received_at?: string | null; [key: string]: unknown } };
  metadata: { analysis_id: string; analyzer: string; analyzer_version?: string | null };
  status: AnalysisStatus;
  issues: string[];
  mentions: Mention[];
  entities: Entity[];
  statements: Statement[];
}
export type SecurityGrade = 'C' | 'S' | 'O';
export type ClassificationReason = 'protective_rule_match' | 'explicit_public_approval'
  | 'analysis_incomplete' | 'policy_scope_mismatch' | 'no_match';

export interface ClassificationEvidence {
  kind: 'statement' | 'raw_pattern' | 'public_approval';
  rule_id: string;
  grade: SecurityGrade;
  source_spans: SourceSpan[];
  statement_id: string | null;
}

export interface ClassificationResult {
  input_id: string;
  analysis_id: string;
  policy_id: string;
  policy_version: string;
  analysis_status: AnalysisStatus;
  recommended_grade: SecurityGrade | null;
  review_required: boolean;
  reason_codes: ClassificationReason[];
  evidence: ClassificationEvidence[];
}

export interface QwenAnalysisStage {
  status: 'pending' | 'completed' | 'failed';
  model: string;
  updated_at: string;
  analyzer_version: string | null;
  error_code: string | null;
  classification: ClassificationResult | null;
  predicates: Record<string, string>;
}

export interface QwenAnalysis extends QwenAnalysisStage {
  processing_ms?: number;
  replacement_analysis?: QwenAnalysisStage | null;
  combination_review?: {
    reviewed_original_grade?: SecurityGrade | null;
    effective_grade: SecurityGrade | null;
    replacement_effective_grade: SecurityGrade | null;
    risk_analysis_ids: string[];
    mask_spans: Array<[number, number]>;
  } | null;
}

export interface AnalysisRecord {
  analysis_id: string;
  variant: 'original' | 'masked';
  text_hash: string;
  result: AnalysisResult;
  classifications?: ClassificationResult[];
  risk_assessments?: RiskAssessment[];
}
export interface DifcBodyVersion {
  body_version: number;
  analysis_id: string | null;
  original_grade: SecurityGrade | null;
  effective_grade: SecurityGrade | null;
}
export interface DecisionRecord {
  decision_id: string;
  analysis_id: string | null;
  action: Action;
  reason_code: string;
  policy_version: string;
  created_at: string;
  original_grade?: string | null;
  effective_grade?: string | null;
  difc?: {
    policy_id: string;
    body_versions?: DifcBodyVersion[];
    original_body_version: number;
    original_analysis_id: string | null;
    original_grade: SecurityGrade | null;
    effective_grade: SecurityGrade | null;
    replacement_body_version: number | null;
    replacement_analysis_id: string | null;
    replacement_original_grade: SecurityGrade | null;
    replacement_effective_grade: SecurityGrade | null;
  } | null;
}
export interface TransmissionRecord {
  source?: 'web_proxy';
  event_id: string;
  attempt_id: string;
  decision_id: string | null;
  payload_analysis_id: string | null;
  outcome: Outcome;
  upstream_status: number | null;
  observed_at: string;
  verified_delivery: boolean;
}
export interface ServerDecision {
  request_id: string;
  source: 'difc' | 'fixture' | 'browser_qwen' | 'gemini_qwen';
  provider?: string | null;
  action: Action;
  reason_code: string;
  policy_id: string;
  created_at: string;
}
export interface BrowserObservation {
  observation_id: string;
  decision_request_id: string | null;
  provider: string;
  observed_at: string;
  action: Action;
  reason: string;
}
export interface NoticeFlowStep {
  request_id: string;
  server_action: Action | null;
  server_reason: string | null;
  browser_action: Action | null;
  browser_reason: string | null;
}
export interface RequestDetail {
  notice_flow?: { original: NoticeFlowStep; notice: NoticeFlowStep } | null;
  history_sources?: Record<string, { request_id: string; analysis_id: string; input_id: string; text_hash: string; text: string; observed_at: string; action: Action }>;
  qwen_analysis?: QwenAnalysis | null;
  gemini_analysis?: QwenAnalysis | null;
  browser_decision?: { action: Action; reason: string };
  server_decision?: ServerDecision | null;
  browser_observations?: BrowserObservation[];
  request: { request_id: string; organization_id: string | null; principal_id: string | null; session_id: string | null; recipient_scope_id: string | null; destination_id: string | null; created_at: string };
  analyses: AnalysisRecord[];
  decisions: DecisionRecord[];
  transmission_events: TransmissionRecord[];
  exposure: { confirmed: number; uncertain: number; issues: string[] };
}
export interface Health { status: string; database: string | boolean; demo: boolean }
