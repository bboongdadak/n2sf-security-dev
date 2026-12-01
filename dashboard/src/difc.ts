import type { AnalysisRecord, DecisionRecord, DifcBodyVersion } from './types';

type DifcEvidence = NonNullable<DecisionRecord['difc']>;

export function bodiesFor(difc: DifcEvidence): DifcBodyVersion[] {
  if (difc.body_versions !== undefined) return difc.body_versions;
  const versions = [{
    body_version: difc.original_body_version, analysis_id: difc.original_analysis_id,
    original_grade: difc.original_grade, effective_grade: difc.effective_grade,
  }];
  if (difc.replacement_body_version != null) versions.push({
    body_version: difc.replacement_body_version, analysis_id: difc.replacement_analysis_id,
    original_grade: difc.replacement_original_grade, effective_grade: difc.replacement_effective_grade,
  });
  return versions;
}

export function bodyLabel(version: number, difc: DifcEvidence, action: DecisionRecord['action']) {
  if (version === difc.original_body_version) return '원본';
  if (version === difc.replacement_body_version) return action === 'MASK' ? '최종 마스킹본' : '마지막 검사본';
  return '중간 마스킹본';
}

export function analysisLabel(record: AnalysisRecord, decisions: DecisionRecord[]) {
  for (const decision of decisions) {
    const difc = decision.difc;
    if (!difc) continue;
    const match = bodiesFor(difc).find(body => body.analysis_id === record.analysis_id &&
      (body.body_version === difc.original_body_version) === (record.variant === 'original'));
    if (match) return `${bodyLabel(match.body_version, difc, decision.action)} · v${match.body_version}`;
  }
  return record.variant === 'original' ? '원본' : '마스킹본';
}
