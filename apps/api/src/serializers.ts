export function serializeFinding(row: any) {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    projectId: row.project_id,
    deliveryMode: row.delivery_mode,
    type: row.type,
    severity: row.severity,
    cweId: row.cwe_id,
    title: row.title,
    description: row.description,
    file: row.file,
    line: row.line,
    endpoint: row.endpoint,
    payloadUsed: row.payload_used,
    stackProfile: { backend: row.stack_backend, frontend: row.stack_frontend },
    source: row.source,
    status: row.status,
    prUrl: row.pr_url,
    bundleId: row.bundle_id,
    evidenceUrls: JSON.parse(row.evidence_urls || '[]'),
    needsExtraReview: Boolean(row.needs_extra_review),
    decision: row.decision
      ? { decision: row.decision, reason: row.decision_reason, decidedBy: row.decided_by, decidedAt: row.decided_at }
      : null,
    ai: parseAiMeta(row.ai_meta_json),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function parseAiMeta(raw: string | null | undefined) {
  if (!raw) return undefined;
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || !('confidence' in parsed)) return undefined;
    return parsed;
  } catch {
    return undefined;
  }
}

export function serializeProject(row: any) {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    name: row.name,
    source: row.source,
    deliveryMode: row.delivery_mode,
    stackProfile: { backend: row.stack_backend, frontend: row.stack_frontend },
    githubRepoFullName: row.github_repo_full_name,
    githubInstallationId: row.github_installation_id,
    stagingUrl: row.staging_url,
    newmanCollectionKey: row.newman_collection_key,
    originalArtifactKey: row.original_artifact_key,
    /** 1 low, 2 normal, 3 crown jewel: how much the project's findings weigh in risk v2. */
    criticality: row.criticality ?? 2,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function serializeBundle(row: any) {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    projectId: row.project_id,
    originalArtifactKey: row.original_artifact_key,
    fixedArtifactKey: row.fixed_artifact_key,
    changelogKey: row.changelog_key,
    filesChanged: JSON.parse(row.files_changed_json || '[]'),
    expiresAt: row.expires_at,
    createdAt: row.created_at,
  };
}
