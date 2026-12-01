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
  source?: 'engine' | 'chrome_extension';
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

export interface AnalysisRecord {
  analysis_id: string;
  variant: 'original' | 'masked';
  text_hash: string;
  result: AnalysisResult;
  classifications?: ClassificationResult[];
}
export interface DecisionRecord {
  decision_id: string;
  analysis_id: string;
  action: Action;
  reason_code: string;
  policy_version: string;
  created_at: string;
  original_grade?: string | null;
  effective_grade?: string | null;
}
export interface TransmissionRecord {
  event_id: string;
  attempt_id: string;
  decision_id: string | null;
  payload_analysis_id: string | null;
  outcome: Outcome;
  upstream_status: number | null;
  observed_at: string;
  verified_delivery: boolean;
}
export interface RequestDetail {
  browser_decision?: { action: Action; reason: string };
  request: { request_id: string; organization_id: string | null; principal_id: string | null; session_id: string | null; recipient_scope_id: string | null; destination_id: string | null; created_at: string };
  analyses: AnalysisRecord[];
  decisions: DecisionRecord[];
  transmission_events: TransmissionRecord[];
  exposure: { confirmed: number; uncertain: number; issues: string[] };
}
export interface Health { status: string; database: string | boolean; demo: boolean }
