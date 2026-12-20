import type { ProofAnalysisResult } from "../ai/proofAnalyzer";
import { parseCurrencyAmount } from "../ai/receiptMath";
import type {
  Decision,
  ExtractionResult,
  FactValue,
  PolicyPacket,
  TransactionRecord,
} from "../schemas";
import { verifyFactValueAgainstSource } from "./evidenceValidator";
import {
  extractAuthoritativeStructuredFacts,
  resolvePolicyBinding,
  type PolicyFamily,
} from "./policyBinding";
import { compileCustomPolicyRules } from "./policyCompiler";
import {
  evaluateGenericUnseenDomain,
  extractGenericKeyValueFacts,
} from "./genericRuleEvaluator";
import {
  resolveEffectivePolicyContent,
  resolveRecordPrecedence,
} from "./recordPrecedence";
import {
  crossCheckProofMerchantAgainstPolicy,
  crossCheckProofsAgainstMessage,
  crossCheckProofsAgainstRecords,
  type ReceiptCrossCheckSummary,
} from "./receiptCrossCheck";

export interface PolicyEngineInput {
  policy_packet: PolicyPacket;
  transaction_records: TransactionRecord[];
  customer_message?: string;
  extraction: ExtractionResult;
  proof_analysis?: ProofAnalysisResult;
  proof_analyses?: ProofAnalysisResult[];
}

export interface RuleCheckTraceItem {
  step: string;
  status: "passed" | "blocked" | "failed" | "skipped";
  detail: string;
}

export interface DecisionTrace {
  policy_id: string;
  policy_version: string;
  policy_family: PolicyFamily;
  recommended_next_action: string;
  rule_checks: RuleCheckTraceItem[];
  receipt_cross_check?: ReceiptCrossCheckSummary;
}

export interface PolicyDecisionResult {
  decision: Decision;
  reason_code: string;
  evidence_ids: string[];
  missing_fields: string[];
  explanation: string;
  key_inconsistency_or_gap: string;
  decision_trace?: DecisionTrace;
}

interface VerifiedEntry {
  value: FactValue;
  source_id: string;
  source_type: "policy_packet" | "verified_record";
}

function normalizeStringValue(value: FactValue | undefined): string | null {
  if (typeof value !== "string") return null;
  return value.trim().toLowerCase();
}

function normalizeNumericValue(value: FactValue | undefined): number | null {
  if (typeof value === "number" && Number.isFinite(value) && value >= 0) {
    return value;
  }
  return null;
}

function normalizeBooleanValue(value: FactValue | undefined): boolean | null {
  if (typeof value === "boolean") {
    return value;
  }
  return null;
}

function dedupeStrings(values: readonly string[]): string[] {
  return Array.from(new Set(values.filter((v) => v.trim().length > 0)));
}

function getDistinctValues(entries: readonly VerifiedEntry[]): FactValue[] {
  const seen = new Set<string>();
  const distinct: FactValue[] = [];
  for (const entry of entries) {
    const key = `${typeof entry.value}:${String(entry.value).trim().toLowerCase()}`;
    if (!seen.has(key)) {
      seen.add(key);
      distinct.push(entry.value);
    }
  }
  return distinct;
}

function formatValuesList(values: readonly FactValue[]): string {
  return values.map((v) => String(v)).join(" vs. ");
}

/**
 * Pure deterministic TypeScript policy decision engine.
 *
 * Binds every evaluation to the validated policy family & version, parses
 * authoritative structured records directly, verifies LLM-extracted values
 * against source text, and enforces strict 4-tier priority ordering:
 *   1. ESCALATE (forged proof, contradicting verified records, conflicting policy rules)
 *   2. APPROVE (verified policy satisfaction or verified exception/approval)
 *   3. REQUEST_INFO (offline required source or missing mandatory prerequisite)
 *   4. REJECT (authoritative available records disprove eligibility)
 */
export function evaluatePolicy(
  input: PolicyEngineInput
): PolicyDecisionResult {
  const effectivePolicyResolution = resolveEffectivePolicyContent(
    input.policy_packet
  );
  const effectivePolicyPacket: PolicyPacket = {
    ...input.policy_packet,
    content: effectivePolicyResolution.effectiveContent,
  };
  const precedence = resolveRecordPrecedence(input.transaction_records);
  const activeTransactionRecords = input.transaction_records.filter(
    (r) =>
      r.availability !== "available" ||
      !precedence.supersededRecordIds.has(r.id)
  );

  const binding = resolvePolicyBinding(effectivePolicyPacket);
  const allowedKeySet = new Set(binding.allowed_rule_keys);
  const ruleChecks: RuleCheckTraceItem[] = [
    {
      step: "Policy Binding",
      status: input.policy_packet.availability === "available" ? "passed" : "blocked",
      detail: `Bound to ${binding.policy_id} (v${binding.policy_version}, family: ${binding.family})`,
    },
  ];

  if (
    effectivePolicyResolution.strippedDraftSection ||
    precedence.correctionNotes.length > 0
  ) {
    const notes = [
      ...(effectivePolicyResolution.strippedDraftSection
        ? ["Final/effective policy section superseded earlier draft section."]
        : []),
      ...precedence.correctionNotes,
    ];
    ruleChecks.push({
      step: "Authority & Precedence",
      status: "passed",
      detail: notes.join(" "),
    });
  }

  const availablePolicyId =
    input.policy_packet.availability === "available"
      ? input.policy_packet.id
      : null;

  const availableRecordMap = new Map<string, string>();
  for (const r of activeTransactionRecords) {
    if (r.availability === "available") {
      availableRecordMap.set(r.id, r.content);
    }
  }
  const offlineRecords = activeTransactionRecords.filter(
    (r) => r.availability === "offline"
  );

  const policyEntriesByField = new Map<string, VerifiedEntry[]>();
  const recordEntriesByField = new Map<string, VerifiedEntry[]>();

  const pushEntry = (
    map: Map<string, VerifiedEntry[]>,
    field: string,
    entry: VerifiedEntry
  ) => {
    // Defect #01 fix: reject rule fields outside the bound policy family
    if (binding.family !== "generic" && !allowedKeySet.has(field)) {
      return;
    }
    const existing = map.get(field) ?? [];
    const duplicate = existing.some(
      (item) =>
        item.source_id === entry.source_id &&
        item.value === entry.value &&
        item.source_type === entry.source_type
    );
    if (!duplicate) {
      existing.push(entry);
      map.set(field, existing);
    }
  };

  // Step A: Authoritative deterministic structured-record extraction (independent of LLM)
  const deterministicFieldSources = new Set<string>();
  const deterministicFacts = extractAuthoritativeStructuredFacts(
    effectivePolicyPacket,
    activeTransactionRecords
  );
  for (const df of deterministicFacts) {
    deterministicFieldSources.add(`${df.source_type}::${df.source_id}::${df.field}`);
    if (df.source_type === "policy_packet") {
      pushEntry(policyEntriesByField, df.field, df);
    } else {
      pushEntry(recordEntriesByField, df.field, df);
    }
  }

  // Step B: Merge value-verified LLM policy_rules & tracked_facts (excluding superseded records
  // and skipping redundant/differently-phrased LLM values for the exact same (source_id, field)
  // already authoritatively parsed in Step A so a single record never false-conflicts with itself).
  if (availablePolicyId !== null) {
    for (const rule of input.extraction.policy_rules) {
      if (
        deterministicFieldSources.has(
          `policy_packet::${rule.source_id}::${rule.key}`
        )
      ) {
        continue;
      }
      if (
        rule.verified === true &&
        rule.source_id === availablePolicyId &&
        verifyFactValueAgainstSource(
          {
            field: rule.key,
            value: rule.value,
            source_type: "policy_packet",
            source_id: rule.source_id,
            verified: true,
          },
          effectivePolicyPacket.content
        )
      ) {
        pushEntry(policyEntriesByField, rule.key, {
          value: rule.value,
          source_id: rule.source_id,
          source_type: "policy_packet",
        });
      }
    }
  }

  for (const fact of input.extraction.tracked_facts) {
    if (!fact.verified) continue;
    if (
      deterministicFieldSources.has(
        `${fact.source_type}::${fact.source_id}::${fact.field}`
      )
    ) {
      continue;
    }

    if (
      fact.source_type === "policy_packet" &&
      availablePolicyId !== null &&
      fact.source_id === availablePolicyId &&
      verifyFactValueAgainstSource(fact, effectivePolicyPacket.content)
    ) {
      pushEntry(policyEntriesByField, fact.field, {
        value: fact.value,
        source_id: fact.source_id,
        source_type: "policy_packet",
      });
    } else if (fact.source_type === "verified_record") {
      if (precedence.supersededRecordIds.has(fact.source_id)) continue;
      const recordContent = availableRecordMap.get(fact.source_id);
      if (
        recordContent !== undefined &&
        verifyFactValueAgainstSource(fact, recordContent)
      ) {
        pushEntry(recordEntriesByField, fact.field, {
          value: fact.value,
          source_id: fact.source_id,
          source_type: "verified_record",
        });
      }
    }
  }

  const getPolicyEntries = (field: string): VerifiedEntry[] =>
    policyEntriesByField.get(field) ?? [];
  const getRecordEntries = (field: string): VerifiedEntry[] =>
    recordEntriesByField.get(field) ?? [];
  const getAllVerifiedEntries = (field: string): VerifiedEntry[] => [
    ...getPolicyEntries(field),
    ...getRecordEntries(field),
  ];

  const allVerifiedRecordSourceIds = dedupeStrings(
    Array.from(recordEntriesByField.values())
      .flat()
      .map((e) => e.source_id)
  );
  const baseAvailableEvidenceIds = dedupeStrings([
    ...(availablePolicyId ? [availablePolicyId] : []),
    ...allVerifiedRecordSourceIds,
  ]);

  const allProofAnalyses: ProofAnalysisResult[] =
    input.proof_analyses && input.proof_analyses.length > 0
      ? input.proof_analyses
      : input.proof_analysis
        ? [input.proof_analysis]
        : [];

  const crossCheck = crossCheckProofsAgainstRecords(
    allProofAnalyses,
    input.transaction_records
  );
  const merchantCheck = crossCheckProofMerchantAgainstPolicy(
    allProofAnalyses,
    input.policy_packet,
    binding.family
  );
  const messageCheck = crossCheckProofsAgainstMessage(
    allProofAnalyses,
    input.customer_message
  );

  const combinedCrossCheck: ReceiptCrossCheckSummary = {
    has_mismatch:
      crossCheck.has_mismatch ||
      merchantCheck.has_mismatch ||
      messageCheck.has_mismatch,
    checks: [
      ...crossCheck.checks,
      ...merchantCheck.checks,
      ...messageCheck.checks,
    ],
    mismatched_proof_ids: dedupeStrings([
      ...crossCheck.mismatched_proof_ids,
      ...merchantCheck.mismatched_proof_ids,
      ...messageCheck.mismatched_proof_ids,
    ]),
    mismatched_record_ids: dedupeStrings([
      ...crossCheck.mismatched_record_ids,
      ...merchantCheck.mismatched_record_ids,
      ...messageCheck.mismatched_record_ids,
    ]),
  };

  const withTrace = (
    result: Omit<PolicyDecisionResult, "decision_trace">,
    nextAction: string
  ): PolicyDecisionResult => ({
    ...result,
    decision_trace: {
      policy_id: binding.policy_id,
      policy_version: binding.policy_version,
      policy_family: binding.family,
      recommended_next_action: nextAction,
      rule_checks: ruleChecks,
      ...(combinedCrossCheck.checks.length > 0
        ? { receipt_cross_check: combinedCrossCheck }
        : {}),
    },
  });

  // -------------------------------------------------------------------------
  // PRIORITY 1: ESCALATE
  // -------------------------------------------------------------------------
  // 1A. Stock photo watermark or internet sample/template receipt -> ESCALATE
  const stockTemplateProof = allProofAnalyses.find(
    (pa) =>
      pa.extracted_fields.is_stock_or_sample_template === true ||
      pa.forensic_metrics?.stock_or_sample_detected === true
  );
  if (stockTemplateProof) {
    const marker =
      stockTemplateProof.extracted_fields.detected_watermark_or_placeholder ??
      "stock watermark or sample template marker";
    ruleChecks.push({
      step: "Proof Forensics",
      status: "failed",
      detail: `Uploaded proof ${stockTemplateProof.filename} flagged as stock/sample template (${marker}).`,
    });
    const proofEvidenceIds = dedupeStrings([
      ...(availablePolicyId ? [availablePolicyId] : []),
      stockTemplateProof.proof_id,
      ...allVerifiedRecordSourceIds,
    ]);
    return withTrace(
      {
        decision: "escalate",
        reason_code: "STOCK_OR_SAMPLE_TEMPLATE_PROOF",
        evidence_ids: proofEvidenceIds,
        missing_fields: [],
        explanation: `Forensic inspection of ${stockTemplateProof.filename} detected a stock-photo watermark or internet sample receipt marker (${marker}). Sample templates and watermarked images cannot verify a real transaction, so this request has been escalated for human fraud review.`,
        key_inconsistency_or_gap:
          stockTemplateProof.forensic_signals[0] ??
          `Uploaded proof contains stock/sample template marker: ${marker}.`,
      },
      "Reject or manually verify; require a genuine unwatermarked transaction receipt."
    );
  }

  // 1B. Duplicate / Reused proof file across different cases (SHA-256) -> ESCALATE
  const reusedProof = allProofAnalyses.find(
    (pa) => pa.forensic_metrics?.duplicate_proof_reuse === true
  );
  if (reusedProof) {
    const hashPrefix = reusedProof.forensic_metrics?.sha256_prefix ?? "matched";
    ruleChecks.push({
      step: "Duplicate Proof Check",
      status: "failed",
      detail: `SHA-256 (${hashPrefix}) of ${reusedProof.filename} was already submitted under a previous case.`,
    });
    const proofEvidenceIds = dedupeStrings([
      ...(availablePolicyId ? [availablePolicyId] : []),
      reusedProof.proof_id,
      ...allVerifiedRecordSourceIds,
    ]);
    return withTrace(
      {
        decision: "escalate",
        reason_code: "DUPLICATE_REUSED_PROOF",
        evidence_ids: proofEvidenceIds,
        missing_fields: [],
        explanation: `The uploaded proof file (${reusedProof.filename}, SHA-256 ${hashPrefix}) matches an identical file previously submitted in another case. Because reused or copied internet receipts cannot be auto-approved across claims, this case has been escalated for fraud verification.`,
        key_inconsistency_or_gap:
          reusedProof.forensic_signals.find((s) =>
            s.toLowerCase().includes("duplicate proof")
          ) ?? `Exact proof file fingerprint (${hashPrefix}) reused across cases.`,
      },
      "Inspect prior case with matching proof SHA-256 fingerprint to prevent duplicate or copied claims."
    );
  }

  // 1C. AI-generated or digitally patched/self-authored proof -> ESCALATE
  const flaggedProof = allProofAnalyses.find(
    (pa) =>
      pa.authenticity_status === "suspected_ai_generated" ||
      pa.authenticity_status === "suspected_tampered_or_patched"
  );
  if (flaggedProof) {
    const label =
      flaggedProof.authenticity_status === "suspected_ai_generated"
        ? "AI-generated image artifacts"
        : "digital patching or tampering";
    ruleChecks.push({
      step: "Proof Forensics",
      status: "failed",
      detail: `Uploaded proof ${flaggedProof.filename} flagged for ${label}.`,
    });
    const proofEvidenceIds = dedupeStrings([
      ...(availablePolicyId ? [availablePolicyId] : []),
      flaggedProof.proof_id,
      ...allVerifiedRecordSourceIds,
    ]);
    return withTrace(
      {
        decision: "escalate",
        reason_code: "SUSPECTED_FORGED_OR_AI_PROOF",
        evidence_ids: proofEvidenceIds,
        missing_fields: [],
        explanation: `Forensic inspection of the uploaded proof (${flaggedProof.filename}) detected visual indicators of ${label}. Because automated approval or rejection cannot rely on potentially altered proof, this case has been escalated for human fraud and policy review.`,
        key_inconsistency_or_gap:
          flaggedProof.forensic_signals[0] ??
          `Uploaded proof flagged as ${flaggedProof.authenticity_status}.`,
      },
      "Route to fraud & policy specialist to inspect original proof."
    );
  }

  // If proof file(s) were attached without any authoritative backend records
  // and EVERY proof came back "inconclusive" (too blurry/cropped/unreadable to verify),
  // block verdict and ask for a clearer original proof document.
  const hasAuthenticProof = allProofAnalyses.some(
    (pa) => pa.authenticity_status === "authentic_likely"
  );
  const inconclusiveProof =
    allProofAnalyses.length > 0 &&
    !hasAuthenticProof &&
    allVerifiedRecordSourceIds.length === 0
      ? allProofAnalyses.find((pa) => pa.authenticity_status === "inconclusive")
      : undefined;
  if (inconclusiveProof) {
    ruleChecks.push({
      step: "Proof Forensics",
      status: "blocked",
      detail: `Uploaded proof ${inconclusiveProof.filename} could not be authenticated (inconclusive clarity/metadata).`,
    });
    const proofEvidenceIds = dedupeStrings([
      ...(availablePolicyId ? [availablePolicyId] : []),
      inconclusiveProof.proof_id,
      ...allVerifiedRecordSourceIds,
    ]);
    return withTrace(
      {
        decision: "request_info",
        reason_code: "PROOF_AUTHENTICITY_INCONCLUSIVE",
        evidence_ids: proofEvidenceIds,
        missing_fields: ["clear_original_proof_document"],
        explanation: `Forensic inspection of ${inconclusiveProof.filename} was inconclusive because key document details could not be verified reliably. No verdict can be issued until a clear, uncropped original bill, written order, or invoice is provided.`,
        key_inconsistency_or_gap:
          inconclusiveProof.forensic_signals[0] ??
          "Uploaded proof authenticity could not be confirmed due to low clarity or missing document details.",
      },
      "Request a clearer, full-frame original bill, invoice, or written order."
    );
  }

  if (hasAuthenticProof) {
    const authenticNames = allProofAnalyses
      .filter((pa) => pa.authenticity_status === "authentic_likely")
      .map((pa) => pa.filename)
      .join(", ");
    ruleChecks.push({
      step: "Proof Forensics",
      status: "passed",
      detail: `Verified ${authenticNames}: passed binary metadata, patch/splice, and AI-generation checks (authentic_likely).`,
    });
  }

  // Receipt vs. Database Record Cross-Check Mismatch -> ESCALATE
  if (crossCheck.has_mismatch) {
    const firstMismatch = crossCheck.checks.find((c) => c.status === "mismatch")!;
    ruleChecks.push({
      step: "Receipt vs. Record Cross-Check",
      status: "failed",
      detail: `${firstMismatch.field} mismatch: proof ${firstMismatch.proof_id} shows "${firstMismatch.proof_value}" vs. record ${firstMismatch.record_id} "${firstMismatch.record_value}".`,
    });
    const mismatchEvidenceIds = dedupeStrings([
      ...(availablePolicyId ? [availablePolicyId] : []),
      ...crossCheck.mismatched_proof_ids,
      ...crossCheck.mismatched_record_ids,
    ]);
    return withTrace(
      {
        decision: "escalate",
        reason_code: "RECEIPT_MISMATCH_WITH_RECORD",
        evidence_ids: mismatchEvidenceIds,
        missing_fields: [],
        explanation: `Side-by-side cross-check found a direct discrepancy between the uploaded proof (${firstMismatch.proof_id}: ${firstMismatch.field} = ${firstMismatch.proof_value}) and authoritative record ${firstMismatch.record_id} (${firstMismatch.record_value}). Because the uploaded proof does not match the database record, this case is escalated for human verification.`,
        key_inconsistency_or_gap: `Receipt ${firstMismatch.field} (${firstMismatch.proof_value}) contradicts ${firstMismatch.record_id} (${firstMismatch.record_value}).`,
      },
      "Verify whether the customer uploaded a receipt from a different order or amount."
    );
  }

  if (crossCheck.checks.length > 0) {
    ruleChecks.push({
      step: "Receipt vs. Record Cross-Check",
      status: "passed",
      detail: `Verified ${crossCheck.checks.length} receipt field(s) match authoritative database records.`,
    });
  }

  // Receipt Merchant vs. Governing Policy Issuer Mismatch -> ESCALATE
  if (merchantCheck.has_mismatch) {
    const firstMismatch = merchantCheck.checks.find(
      (c) => c.status === "mismatch"
    )!;
    ruleChecks.push({
      step: "Merchant vs. Policy Check",
      status: "failed",
      detail: `Receipt merchant "${firstMismatch.proof_value}" does not match governing policy issuer "${firstMismatch.record_value}".`,
    });
    const mismatchEvidenceIds = dedupeStrings([
      ...(availablePolicyId ? [availablePolicyId] : []),
      ...merchantCheck.mismatched_proof_ids,
      ...allVerifiedRecordSourceIds,
    ]);
    return withTrace(
      {
        decision: "escalate",
        reason_code: "MERCHANT_MISMATCH_WITH_POLICY",
        evidence_ids: mismatchEvidenceIds,
        missing_fields: [],
        explanation: `The uploaded proof (${firstMismatch.proof_id}) was issued by "${firstMismatch.proof_value}", which does not match the governing policy organization ("${firstMismatch.record_value}"). Because a receipt from an unrelated merchant or external source cannot satisfy this policy automatically, the request has been escalated for human review.`,
        key_inconsistency_or_gap: `Receipt merchant "${firstMismatch.proof_value}" does not match policy issuer "${firstMismatch.record_value}".`,
      },
      "Verify whether the requester uploaded an internet or third-party merchant receipt."
    );
  }

  if (merchantCheck.checks.length > 0) {
    ruleChecks.push({
      step: "Merchant vs. Policy Check",
      status: "passed",
      detail: `Receipt merchant aligns with governing policy issuer (${merchantCheck.checks[0].record_value}).`,
    });
  }

  // Customer Message Claim vs. Uploaded Receipt Mismatch -> ESCALATE
  if (messageCheck.has_mismatch) {
    const firstMismatch = messageCheck.checks.find(
      (c) => c.status === "mismatch"
    )!;
    ruleChecks.push({
      step: "Claim vs. Receipt Cross-Check",
      status: "failed",
      detail: `Customer message ${firstMismatch.field} ("${firstMismatch.record_value}") contradicts uploaded proof ${firstMismatch.proof_id} ("${firstMismatch.proof_value}").`,
    });
    const mismatchEvidenceIds = dedupeStrings([
      ...(availablePolicyId ? [availablePolicyId] : []),
      ...messageCheck.mismatched_proof_ids,
      ...allVerifiedRecordSourceIds,
    ]);
    return withTrace(
      {
        decision: "escalate",
        reason_code: "RECEIPT_MISMATCH_WITH_CLAIM",
        evidence_ids: mismatchEvidenceIds,
        missing_fields: [],
        explanation: `The details stated in the customer request (${firstMismatch.field}: ${firstMismatch.record_value}) contradict the uploaded proof (${firstMismatch.proof_id}: ${firstMismatch.proof_value}). Because the submitted receipt does not match the customer's stated purchase, this case has been escalated for verification.`,
        key_inconsistency_or_gap: `Claimed ${firstMismatch.field} (${firstMismatch.record_value}) contradicts uploaded receipt (${firstMismatch.proof_value}).`,
      },
      "Confirm whether the requester attached an unrelated or copied receipt."
    );
  }

  if (messageCheck.checks.length > 0) {
    ruleChecks.push({
      step: "Claim vs. Receipt Cross-Check",
      status: "passed",
      detail: `Customer message details match ${messageCheck.checks.length} extracted receipt field(s).`,
    });
  }

  const recordsConflictEntries = getRecordEntries("records_conflict");
  const hasExplicitConflict = recordsConflictEntries.some(
    (entry) => normalizeBooleanValue(entry.value) === true
  );
  if (hasExplicitConflict) {
    ruleChecks.push({
      step: "Conflict Check",
      status: "failed",
      detail: "Authoritative records report records_conflict=true.",
    });
    const conflictSources = dedupeStrings([
      ...(availablePolicyId ? [availablePolicyId] : []),
      ...recordsConflictEntries.map((e) => e.source_id),
      ...allVerifiedRecordSourceIds,
    ]);
    return withTrace(
      {
        decision: "escalate",
        reason_code: "CONFLICTING_VERIFIED_RECORDS",
        evidence_ids: conflictSources,
        missing_fields: [],
        explanation:
          "Available authoritative transaction records report a direct conflict that cannot be resolved deterministically. The request has been escalated for human specialist review before any action is taken.",
        key_inconsistency_or_gap:
          input.extraction.key_inconsistency_or_gap ||
          "Verified transaction records directly contradict each other.",
      },
      "Escalate to financial reconciliation specialist to resolve conflicting ledgers."
    );
  }

  for (const [field, entries] of recordEntriesByField.entries()) {
    const distinct = getDistinctValues(entries);
    if (distinct.length > 1) {
      ruleChecks.push({
        step: "Conflict Check",
        status: "failed",
        detail: `Contradictory verified records for ${field}: ${formatValuesList(distinct)}.`,
      });
      const conflictSources = dedupeStrings([
        ...(availablePolicyId ? [availablePolicyId] : []),
        ...entries.map((e) => e.source_id),
      ]);
      return withTrace(
        {
          decision: "escalate",
          reason_code: "CONFLICTING_VERIFIED_RECORDS",
          evidence_ids: conflictSources,
          missing_fields: [],
          explanation: `Available authoritative records provide conflicting values for ${field} (${formatValuesList(distinct)}). Because this discrepancy cannot be resolved deterministically, the case is escalated for human review.`,
          key_inconsistency_or_gap: `Conflicting verified record values for ${field}: ${formatValuesList(distinct)}.`,
        },
        `Reconcile conflicting ${field} values across authoritative records.`
      );
    }
  }

  for (const [key, entries] of policyEntriesByField.entries()) {
    const distinct = getDistinctValues(entries);
    if (distinct.length > 1) {
      ruleChecks.push({
        step: "Policy Consistency",
        status: "failed",
        detail: `Conflicting policy constraints on ${key}: ${formatValuesList(distinct)}.`,
      });
      return withTrace(
        {
          decision: "escalate",
          reason_code: "AMBIGUOUS_POLICY",
          evidence_ids: dedupeStrings([
            ...(availablePolicyId ? [availablePolicyId] : []),
            ...allVerifiedRecordSourceIds,
          ]),
          missing_fields: [],
          explanation: `The verified policy packet contains conflicting constraints for ${key} (${formatValuesList(distinct)}). The case has been escalated so a policy specialist can determine the governing rule.`,
          key_inconsistency_or_gap: `Conflicting policy rule values for ${key}: ${formatValuesList(distinct)}.`,
        },
        "Escalate to policy owner to resolve conflicting policy rule definitions."
      );
    }
  }

  ruleChecks.push({
    step: "Conflict Check",
    status: "passed",
    detail: "No contradicting authoritative records or ambiguous policy rules.",
  });

  if (availablePolicyId === null) {
    return withTrace(
      {
        decision: "request_info",
        reason_code: "REQUIRED_SOURCE_UNAVAILABLE",
        evidence_ids: allVerifiedRecordSourceIds,
        missing_fields: ["policy_packet"],
        explanation:
          "The governing policy packet is currently offline and cannot be verified. Additional verification is required once the policy source is available before a final decision can be made.",
        key_inconsistency_or_gap:
          "Policy packet is offline; applicable eligibility rules cannot be confirmed.",
      },
      "Retry evaluation once the governing policy packet is back online."
    );
  }

  // Extract normalized verified values (bound to policy family)
  const duplicateChargeEntry = getRecordEntries("duplicate_charge_status")[0];
  const duplicateChargeStatus = normalizeStringValue(
    duplicateChargeEntry?.value
  );

  const warrantyStatusEntry = getRecordEntries("warranty_status")[0];
  const warrantyStatus = normalizeStringValue(warrantyStatusEntry?.value);
  const warrantyWindowEntry = getAllVerifiedEntries("warranty_window_days")[0];
  const warrantyWindowDays = normalizeNumericValue(warrantyWindowEntry?.value);

  const refundWindowEntry = getAllVerifiedEntries("refund_window_days")[0];
  const refundWindowDays = normalizeNumericValue(refundWindowEntry?.value);

  const authenticProofWithAge = allProofAnalyses.find(
    (pa) =>
      pa.authenticity_status === "authentic_likely" &&
      typeof pa.extracted_fields.purchase_age_days === "number"
  );
  const purchaseAgeEntry =
    getRecordEntries("purchase_age_days")[0] ??
    (authenticProofWithAge
      ? {
          value: authenticProofWithAge.extracted_fields.purchase_age_days!,
          source_id: authenticProofWithAge.proof_id,
          source_type: "verified_record" as const,
        }
      : undefined);
  const purchaseAgeDays = normalizeNumericValue(purchaseAgeEntry?.value);

  const exceptionStatusEntry = getRecordEntries("exception_register_status")[0];
  const exceptionStatus = normalizeStringValue(exceptionStatusEntry?.value);
  const exceptionExtensionEntry = getAllVerifiedEntries(
    "exception_extension_days"
  )[0];
  const exceptionExtensionDays = normalizeNumericValue(
    exceptionExtensionEntry?.value
  );

  const writtenApprovalEntry = getRecordEntries("written_approval_status")[0];
  const writtenApprovalStatus = normalizeStringValue(
    writtenApprovalEntry?.value
  );
  const availableBalanceEntry = getRecordEntries("available_balance")[0];
  const availableBalance = normalizeNumericValue(availableBalanceEntry?.value);
  const requestedUnitsEntry = getRecordEntries("requested_units")[0];
  const requestedUnits = normalizeNumericValue(requestedUnitsEntry?.value);

  const customerClaimedException =
    input.extraction.customer_claims.some(
      (c) =>
        c.field === "exception_register_status" ||
        c.field === "exception_extension_days" ||
        c.field.includes("exception") ||
        c.field.includes("approval")
    ) ||
    input.extraction.tracked_facts.some(
      (f) =>
        f.source_type === "requester_claim" &&
        (f.field === "exception_register_status" ||
          f.field === "exception_extension_days" ||
          f.field.includes("exception") ||
          f.field.includes("approval"))
    );

  // -------------------------------------------------------------------------
  // FAMILY 1: HR / WRITTEN-APPROVAL GATED LEAVE OR QUOTA REQUESTS
  // (Only executes when policy family is hr_leave or generic with HR fields)
  // -------------------------------------------------------------------------
  if (
    binding.family === "hr_leave" ||
    (binding.family === "generic" &&
      (writtenApprovalStatus !== null || availableBalance !== null))
  ) {
    const coreEvidenceIds = dedupeStrings([
      availablePolicyId,
      ...(availableBalanceEntry ? [availableBalanceEntry.source_id] : []),
      ...(requestedUnitsEntry ? [requestedUnitsEntry.source_id] : []),
    ]);
    const approvalEvidenceIds = dedupeStrings([
      ...coreEvidenceIds,
      ...(writtenApprovalEntry ? [writtenApprovalEntry.source_id] : []),
    ]);

    if (
      availableBalance !== null &&
      requestedUnits !== null &&
      availableBalance < requestedUnits
    ) {
      ruleChecks.push({
        step: "Balance Check",
        status: "failed",
        detail: `Available balance (${availableBalance}) < requested (${requestedUnits}).`,
      });
      return withTrace(
        {
          decision: "reject",
          reason_code: "INSUFFICIENT_BALANCE",
          evidence_ids: coreEvidenceIds,
          missing_fields: [],
          explanation: `Verified records show an available balance of ${availableBalance}, which is insufficient for the requested ${requestedUnits} units under ${binding.policy_id}. Because authoritative records confirm the balance requirement is not met, the request is rejected.`,
          key_inconsistency_or_gap: `Available balance (${availableBalance}) is less than requested units (${requestedUnits}).`,
        },
        "Notify requester of insufficient verified balance."
      );
    }

    ruleChecks.push({
      step: "Balance Check",
      status: "passed",
      detail:
        availableBalance !== null
          ? `Verified balance (${availableBalance}) satisfies request.`
          : "Balance prerequisite checked.",
    });

    if (
      writtenApprovalStatus === "confirmed_approval" ||
      writtenApprovalStatus === "written_approval_recorded" ||
      writtenApprovalStatus === "confirmed" ||
      writtenApprovalStatus === "approved"
    ) {
      ruleChecks.push({
        step: "Written Approval Register",
        status: "passed",
        detail: "Written approval confirmed in authoritative HR register.",
      });
      return withTrace(
        {
          decision: "approve",
          reason_code: "VERIFIED_WRITTEN_APPROVAL",
          evidence_ids: approvalEvidenceIds,
          missing_fields: [],
          explanation: `Verified records confirm sufficient balance and a recorded written approval in the authoritative HR Leave Register under ${binding.policy_id}. The request is approved based on verified register evidence.`,
          key_inconsistency_or_gap:
            input.extraction.key_inconsistency_or_gap ||
            "No unresolved inconsistency; verified written approval and balance requirements are met.",
        },
        "Approve leave request and log verified HR register reference."
      );
    }

    if (
      writtenApprovalStatus === "no_approval" ||
      writtenApprovalStatus === "no_written_approval" ||
      writtenApprovalStatus === "not_recorded" ||
      writtenApprovalStatus === "not_found" ||
      writtenApprovalStatus === "none"
    ) {
      ruleChecks.push({
        step: "Written Approval Register",
        status: "failed",
        detail: "Available HR register confirms no_approval.",
      });
      return withTrace(
        {
          decision: "reject",
          reason_code: "MISSING_REQUIRED_APPROVAL",
          evidence_ids: approvalEvidenceIds,
          missing_fields: [],
          explanation: `Policy ${binding.policy_id} requires a recorded written approval in the authoritative HR Leave Register, and verbal assurances do not satisfy this rule. Because the available register confirms no written approval is on file, the request is rejected.`,
          key_inconsistency_or_gap:
            input.extraction.key_inconsistency_or_gap ||
            "Available authoritative HR register confirms no written approval is recorded.",
        },
        "Inform requester that written approval must be recorded in the HR Leave Register."
      );
    }

    if (
      offlineRecords.length > 0 ||
      writtenApprovalStatus === "unavailable" ||
      writtenApprovalStatus === "unknown"
    ) {
      ruleChecks.push({
        step: "Written Approval Register",
        status: "blocked",
        detail: "HR Leave Register is offline/unavailable.",
      });
      return withTrace(
        {
          decision: "request_info",
          reason_code: "REQUIRED_SOURCE_UNAVAILABLE",
          evidence_ids: coreEvidenceIds,
          missing_fields: ["hr_leave_register_verification"],
          explanation: `Policy ${binding.policy_id} requires verifying written approval in the HR Leave Register, which is currently offline. The request cannot be rejected while the required register is unavailable and requires verification once restored.`,
          key_inconsistency_or_gap:
            "HR Leave Register is offline; hr_leave_register_verification cannot yet be completed.",
        },
        "Wait for HR Leave Register to come online and re-verify written approval."
      );
    }

    ruleChecks.push({
      step: "Written Approval Register",
      status: "blocked",
      detail: "Missing verified written approval status.",
    });
    return withTrace(
      {
        decision: "request_info",
        reason_code: "MISSING_REQUIRED_PROOF",
        evidence_ids: coreEvidenceIds,
        missing_fields: ["hr_leave_register_verification"],
        explanation: `Policy ${binding.policy_id} requires verified written approval from the HR Leave Register, but no register verification record is available. Please provide or restore the HR Leave Register verification before a decision can be made.`,
        key_inconsistency_or_gap:
          "Missing verified HR Leave Register status (hr_leave_register_verification).",
      },
      "Obtain HR Leave Register verification before finalizing decision."
    );
  }

  // -------------------------------------------------------------------------
  // FAMILY 2: DUPLICATE CHARGE EVALUATION
  // -------------------------------------------------------------------------
  if (
    binding.family === "billing_duplicate" ||
    (binding.family === "generic" && duplicateChargeStatus !== null)
  ) {
    const evidenceIds = dedupeStrings([
      availablePolicyId,
      ...(duplicateChargeEntry ? [duplicateChargeEntry.source_id] : []),
    ]);

    if (duplicateChargeStatus === "confirmed_duplicate") {
      ruleChecks.push({
        step: "Payment Settlement Check",
        status: "passed",
        detail: "Two settled captures confirmed (confirmed_duplicate).",
      });
      return withTrace(
        {
          decision: "approve",
          reason_code: "VERIFIED_DUPLICATE_CHARGE",
          evidence_ids: evidenceIds,
          missing_fields: [],
          explanation:
            "Verified payment ledger records confirm two settled captures for the same order under the applicable billing policy. The duplicate-charge refund is approved based on authoritative settlement evidence.",
          key_inconsistency_or_gap:
            input.extraction.key_inconsistency_or_gap ||
            "No unresolved inconsistency; duplicate settled capture verified.",
        },
        "Issue refund for the single duplicate settled capture."
      );
    }

    if (duplicateChargeStatus === "no_duplicate") {
      ruleChecks.push({
        step: "Payment Settlement Check",
        status: "failed",
        detail: "Single settled capture confirmed (no_duplicate).",
      });
      return withTrace(
        {
          decision: "reject",
          reason_code: "NO_DUPLICATE_CHARGE_FOUND",
          evidence_ids: evidenceIds,
          missing_fields: [],
          explanation:
            "Authoritative payment ledger records confirm only a single settled capture (with any extra line being a temporary authorization hold). Because verified billing evidence disproves a duplicate charge, the refund request is rejected.",
          key_inconsistency_or_gap:
            input.extraction.key_inconsistency_or_gap ||
            "Verified payment ledger shows no duplicate settled capture.",
        },
        "Explain pending authorization hold auto-release (1–7 business days); do not refund."
      );
    }

    if (offlineRecords.length > 0 || duplicateChargeStatus === "unresolved") {
      ruleChecks.push({
        step: "Payment Settlement Check",
        status: "blocked",
        detail: "Payment ledger is offline or settlement status is unresolved.",
      });
      return withTrace(
        {
          decision: "request_info",
          reason_code: "REQUIRED_SOURCE_UNAVAILABLE",
          evidence_ids: evidenceIds,
          missing_fields: ["duplicate_charge_verification"],
          explanation:
            "The duplicate charge status remains unverified because the authoritative payment ledger is currently offline or pending sync. Because payment refunds are irreversible, verification must complete before any refund is issued.",
          key_inconsistency_or_gap:
            "Required payment ledger is offline; duplicate charge cannot yet be confirmed.",
        },
        "Hold until Payment Ledger is online to confirm settled captures."
      );
    }
  }

  // -------------------------------------------------------------------------
  // FAMILY 3: HARDWARE WARRANTY EVALUATION (Defect #09 Fix: Inspection Guard FIRST!)
  // -------------------------------------------------------------------------
  if (
    binding.family === "warranty" ||
    (binding.family === "generic" &&
      (warrantyStatus !== null || warrantyWindowDays !== null))
  ) {
    const evidenceIds = dedupeStrings([
      availablePolicyId,
      ...(warrantyStatusEntry ? [warrantyStatusEntry.source_id] : []),
      ...(purchaseAgeEntry ? [purchaseAgeEntry.source_id] : []),
    ]);

    // BLOCKING GUARD (Defect #09 fix): Never let purchaseAge <= warrantyWindowDays
    // bypass a missing, offline, or unresolved Quality Inspection prerequisite!
    if (warrantyStatus === "not_covered") {
      ruleChecks.push({
        step: "Authorized Inspection Prerequisite",
        status: "failed",
        detail: "Inspection record confirms warranty_status = not_covered.",
      });
      return withTrace(
        {
          decision: "reject",
          reason_code: "WARRANTY_NOT_COVERED",
          evidence_ids: evidenceIds,
          missing_fields: [],
          explanation:
            "Authoritative inspection records confirm that the item is not covered under the applicable hardware warranty terms. Because verified evidence establishes ineligibility, the request is rejected.",
          key_inconsistency_or_gap:
            input.extraction.key_inconsistency_or_gap ||
            "Verified inspection records confirm the request is not covered by warranty.",
        },
        "Deny warranty replacement and share out-of-warranty repair options."
      );
    }

    // If the purchase is already definitively past the warranty window and no offline register
    // or coverage override exists, reject immediately rather than requesting an unnecessary inspection.
    if (
      warrantyWindowDays !== null &&
      purchaseAgeDays !== null &&
      purchaseAgeDays > warrantyWindowDays &&
      warrantyStatus !== "covered" &&
      offlineRecords.length === 0
    ) {
      ruleChecks.push({
        step: "Warranty Window Check",
        status: "failed",
        detail: `Purchase age (${purchaseAgeDays} days) exceeds ${warrantyWindowDays}-day warranty window.`,
      });
      return withTrace(
        {
          decision: "reject",
          reason_code: "WARRANTY_WINDOW_EXCEEDED",
          evidence_ids: evidenceIds,
          missing_fields: [],
          explanation: `Verified records establish a purchase age of ${purchaseAgeDays} days, exceeding the ${warrantyWindowDays}-day hardware warranty window. Because the warranty period has expired with no verified coverage override, the request is rejected.`,
          key_inconsistency_or_gap: `Purchase age (${purchaseAgeDays} days) exceeds the ${warrantyWindowDays}-day warranty window.`,
        },
        "Notify customer that the warranty window has expired."
      );
    }

    if (
      binding.requires_inspection &&
      (offlineRecords.length > 0 ||
        warrantyStatus === "unresolved" ||
        warrantyStatus === null)
    ) {
      const reason =
        offlineRecords.length > 0 || warrantyStatus === "unresolved"
          ? "REQUIRED_SOURCE_UNAVAILABLE"
          : "MISSING_REQUIRED_PROOF";
      ruleChecks.push({
        step: "Authorized Inspection Prerequisite",
        status: "blocked",
        detail:
          offlineRecords.length > 0
            ? "Quality Inspection Record is offline; date window cannot bypass inspection."
            : "Quality Inspection verification is missing/unresolved.",
      });
      return withTrace(
        {
          decision: "request_info",
          reason_code: reason,
          evidence_ids: evidenceIds,
          missing_fields: ["warranty_inspection_verification"],
          explanation: `Policy ${binding.policy_id} requires an authorized Quality Inspection Record confirming defect coverage before warranty approval, even when the purchase is within the warranty window. Because the inspection record is currently offline or unresolved, verification is required before a decision can be made.`,
          key_inconsistency_or_gap:
            "Required Quality Inspection Record is offline or unconfirmed; warranty coverage cannot be assumed from purchase age alone.",
        },
        "Await online Quality Inspection Record to confirm defect coverage."
      );
    }

    if (warrantyStatus === "covered") {
      ruleChecks.push({
        step: "Authorized Inspection Prerequisite",
        status: "passed",
        detail: "Quality Inspection Record confirms warranty_status = covered.",
      });
      return withTrace(
        {
          decision: "approve",
          reason_code: "VERIFIED_WARRANTY_COVERAGE",
          evidence_ids: evidenceIds,
          missing_fields: [],
          explanation:
            "Verified inspection and transaction records confirm that the item is covered under the applicable hardware warranty policy. The warranty replacement request is approved based on authoritative inspection evidence.",
          key_inconsistency_or_gap:
            input.extraction.key_inconsistency_or_gap ||
            "No unresolved inconsistency; warranty coverage verified.",
        },
        "Approve warranty replacement under verified inspection report."
      );
    }

    if (warrantyWindowDays !== null) {
      if (purchaseAgeDays === null) {
        return withTrace(
          {
            decision: "request_info",
            reason_code: "MISSING_REQUIRED_PROOF",
            evidence_ids: evidenceIds,
            missing_fields: ["purchase_age_days"],
            explanation:
              "The warranty policy requires verifying the purchase age against the warranty window, but no verified purchase age is available. Please provide or restore the verified purchase record.",
            key_inconsistency_or_gap:
              "Verified purchase_age_days is missing to evaluate warranty eligibility.",
          },
          "Request verified purchase record."
        );
      }

      if (purchaseAgeDays <= warrantyWindowDays) {
        return withTrace(
          {
            decision: "approve",
            reason_code: "WITHIN_WARRANTY_WINDOW",
            evidence_ids: evidenceIds,
            missing_fields: [],
            explanation: `Verified records establish a purchase age of ${purchaseAgeDays} days, which is within the ${warrantyWindowDays}-day warranty window. The request is approved under the governing policy.`,
            key_inconsistency_or_gap:
              input.extraction.key_inconsistency_or_gap ||
              "No unresolved inconsistency; purchase is within warranty window.",
          },
          "Proceed with standard warranty resolution."
        );
      }

      return withTrace(
        {
          decision: "reject",
          reason_code: "WARRANTY_WINDOW_EXCEEDED",
          evidence_ids: evidenceIds,
          missing_fields: [],
          explanation: `Verified records establish a purchase age of ${purchaseAgeDays} days, exceeding the ${warrantyWindowDays}-day warranty window. Because the authoritative policy limit is exceeded, the request is rejected.`,
          key_inconsistency_or_gap: `Purchase age (${purchaseAgeDays} days) exceeds the ${warrantyWindowDays}-day warranty window.`,
        },
        "Notify customer that the warranty window has expired."
      );
    }
  }

  // -------------------------------------------------------------------------
  // FAMILY 4: REFUND WINDOW & EXCEPTION REGISTER EVALUATION
  // -------------------------------------------------------------------------
  if (refundWindowDays !== null) {
    if (purchaseAgeDays === null) {
      ruleChecks.push({
        step: "Purchase Age Verification",
        status: "blocked",
        detail: "Verified purchase_age_days is missing.",
      });
      return withTrace(
        {
          decision: "request_info",
          reason_code:
            offlineRecords.length > 0
              ? "REQUIRED_SOURCE_UNAVAILABLE"
              : "MISSING_REQUIRED_PROOF",
          evidence_ids: baseAvailableEvidenceIds,
          missing_fields: ["purchase_age_days"],
          explanation:
            "The refund policy requires verifying the purchase age against the standard refund window, but verified purchase age data is missing. Additional verified transaction evidence is required before a decision can be made.",
          key_inconsistency_or_gap:
            "Verified purchase_age_days is missing from available records.",
        },
        "Obtain verified purchase record before evaluating refund window."
      );
    }

    const coreEvidenceIds = dedupeStrings([
      availablePolicyId,
      purchaseAgeEntry.source_id,
    ]);

    if (purchaseAgeDays <= refundWindowDays) {
      ruleChecks.push({
        step: "Standard Refund Window",
        status: "passed",
        detail: `Verified purchase age (${purchaseAgeDays}d) <= ${refundWindowDays}d window.`,
      });
      return withTrace(
        {
          decision: "approve",
          reason_code: "WITHIN_REFUND_WINDOW",
          evidence_ids: coreEvidenceIds,
          missing_fields: [],
          explanation: `Verified transaction records show a purchase age of ${purchaseAgeDays} days, which falls within the ${refundWindowDays}-day standard refund window. The refund is approved based on authoritative policy and transaction evidence.`,
          key_inconsistency_or_gap:
            input.extraction.key_inconsistency_or_gap ||
            "No unresolved inconsistency; purchase satisfies standard refund window.",
        },
        "Approve standard refund under verified window."
      );
    }

    ruleChecks.push({
      step: "Standard Refund Window",
      status: "failed",
      detail: `Verified purchase age (${purchaseAgeDays}d) > ${refundWindowDays}d window.`,
    });

    const exceptionEvidenceIds = dedupeStrings([
      ...coreEvidenceIds,
      ...(exceptionStatusEntry ? [exceptionStatusEntry.source_id] : []),
    ]);

    if (exceptionStatus === "confirmed_extension") {
      const extensionCoversAge =
        exceptionExtensionDays === null
          ? true
          : purchaseAgeDays <= refundWindowDays + exceptionExtensionDays ||
            purchaseAgeDays <= exceptionExtensionDays;

      if (extensionCoversAge) {
        ruleChecks.push({
          step: "Exception Register",
          status: "passed",
          detail: "Exception Register confirms valid extension covering purchase age.",
        });
        return withTrace(
          {
            decision: "approve",
            reason_code: "VERIFIED_POLICY_EXCEPTION",
            evidence_ids: exceptionEvidenceIds,
            missing_fields: [],
            explanation: `Although the purchase age of ${purchaseAgeDays} days exceeds the ${refundWindowDays}-day standard refund window, the available exception register explicitly confirms a valid policy exception covering this request. The refund is approved based on verified policy and exception records.`,
            key_inconsistency_or_gap:
              input.extraction.key_inconsistency_or_gap ||
              "Standard window exceeded, but verified exception register confirms coverage.",
          },
          "Approve refund citing verified Exception Register entry."
        );
      }

      ruleChecks.push({
        step: "Exception Register",
        status: "failed",
        detail: "Verified extension days insufficient to cover purchase age.",
      });
      return withTrace(
        {
          decision: "reject",
          reason_code: "REFUND_WINDOW_EXCEEDED",
          evidence_ids: exceptionEvidenceIds,
          missing_fields: [],
          explanation: `Verified records show a purchase age of ${purchaseAgeDays} days, which exceeds both the ${refundWindowDays}-day standard refund window and the verified exception extension. Because the extended policy limit is exceeded, the request is rejected.`,
          key_inconsistency_or_gap: `Purchase age (${purchaseAgeDays} days) exceeds the extended refund window.`,
        },
        "Deny refund because purchase age exceeds extended window."
      );
    }

    if (exceptionStatus === "no_extension") {
      ruleChecks.push({
        step: "Exception Register",
        status: "failed",
        detail: "Available Exception Register confirms no_extension.",
      });
      return withTrace(
        {
          decision: "reject",
          reason_code: "REFUND_WINDOW_EXCEEDED",
          evidence_ids: exceptionEvidenceIds,
          missing_fields: [],
          explanation: `Verified records establish a purchase age of ${purchaseAgeDays} days, exceeding the ${refundWindowDays}-day standard refund window. The available exception register confirms no authorized extension exists, so the refund request is rejected.`,
          key_inconsistency_or_gap: `Purchase age (${purchaseAgeDays} days) exceeds the ${refundWindowDays}-day window and the available exception register confirms no_extension.`,
        },
        "Deny refund and cite standard window + Exception Register."
      );
    }

    const hasOfflineExceptionOrSource =
      offlineRecords.length > 0 ||
      exceptionStatus === "unavailable" ||
      exceptionStatus === "unknown";

    if (hasOfflineExceptionOrSource) {
      ruleChecks.push({
        step: "Exception Register",
        status: "blocked",
        detail: "Exception Register is offline/unavailable.",
      });
      return withTrace(
        {
          decision: "request_info",
          reason_code: "REQUIRED_SOURCE_UNAVAILABLE",
          evidence_ids: coreEvidenceIds,
          missing_fields: ["exception_register_verification"],
          explanation: `Verified records show a purchase age of ${purchaseAgeDays} days, which is beyond the ${refundWindowDays}-day standard refund window, but the required exception register is currently unavailable. The request cannot be rejected while the exception register is offline and requires verification once the source is restored.`,
          key_inconsistency_or_gap: `Purchase age (${purchaseAgeDays} days) exceeds the ${refundWindowDays}-day window, and exception register verification is unavailable because the source is offline.`,
        },
        "Hold request until Exception Register is back online."
      );
    }

    if (customerClaimedException) {
      ruleChecks.push({
        step: "Exception Register",
        status: "blocked",
        detail: "Customer claimed an exception, but no register record was supplied.",
      });
      return withTrace(
        {
          decision: "request_info",
          reason_code: "MISSING_REQUIRED_PROOF",
          evidence_ids: coreEvidenceIds,
          missing_fields: ["exception_register_verification"],
          explanation: `Verified records show a purchase age of ${purchaseAgeDays} days, exceeding the ${refundWindowDays}-day standard refund window, and the customer claims an authorized exception. Verification from the exception register is required before a final determination can be made.`,
          key_inconsistency_or_gap:
            "Customer claims an exception, but no exception register record is present to verify it.",
        },
        "Query Exception Register to verify claimed exception."
      );
    }

    ruleChecks.push({
      step: "Exception Register",
      status: "failed",
      detail: "Outside standard refund window with no verified exception.",
    });
    return withTrace(
      {
        decision: "reject",
        reason_code: "REFUND_WINDOW_EXCEEDED",
        evidence_ids: coreEvidenceIds,
        missing_fields: [],
        explanation: `Verified transaction records show a purchase age of ${purchaseAgeDays} days, which exceeds the ${refundWindowDays}-day standard refund window. With no verified exception covering the request, the refund is rejected.`,
        key_inconsistency_or_gap: `Purchase age (${purchaseAgeDays} days) exceeds the ${refundWindowDays}-day standard refund window.`,
      },
      "Deny refund citing expired standard refund window."
    );
  }

  // -------------------------------------------------------------------------
  // DYNAMIC CUSTOM B2B POLICY COMPILER EVALUATION (For custom policies added in Settings)
  // -------------------------------------------------------------------------
  if (binding.family === "generic" && availablePolicyId !== null) {
    const compiled = compileCustomPolicyRules(input.policy_packet);
    const hasCompiledPredicates =
      compiled.max_window_days !== null ||
      compiled.max_claim_amount !== null ||
      compiled.requires_documentary_proof;

    if (hasCompiledPredicates && allProofAnalyses.length > 0) {
      const authenticProofs = allProofAnalyses.filter(
        (pa) => pa.authenticity_status === "authentic_likely"
      );
      const customEvidenceIds = dedupeStrings([
        availablePolicyId,
        ...authenticProofs.map((p) => p.proof_id),
        ...allVerifiedRecordSourceIds,
      ]);

      ruleChecks.push({
        step: "Custom Policy Compiler",
        status: "passed",
        detail: `Compiled custom B2B policy ${compiled.policy_id} (${[
          compiled.max_window_days !== null
            ? `window <= ${compiled.max_window_days}d`
            : null,
          compiled.max_claim_amount !== null
            ? `cap <= $${compiled.max_claim_amount}`
            : null,
          compiled.requires_documentary_proof ? "documentary proof required" : null,
        ]
          .filter(Boolean)
          .join(", ")}).`,
      });

      // Check compiled claim amount cap against parsed authentic proof total
      if (compiled.max_claim_amount !== null) {
        const proofWithAmount = authenticProofs.find(
          (p) => parseCurrencyAmount(p.extracted_fields.total_amount) !== null
        );
        const parsedAmount = proofWithAmount
          ? parseCurrencyAmount(proofWithAmount.extracted_fields.total_amount)
          : null;

        if (parsedAmount === null) {
          ruleChecks.push({
            step: "Custom Claim Cap Check",
            status: "blocked",
            detail: `Policy caps claims at $${compiled.max_claim_amount}, but proof total could not be read.`,
          });
          return withTrace(
            {
              decision: "request_info",
              reason_code: "MISSING_REQUIRED_PROOF",
              evidence_ids: customEvidenceIds,
              missing_fields: ["proof_total_amount"],
              explanation: `Compiled custom policy ${compiled.policy_id} enforces a maximum claim cap of $${compiled.max_claim_amount}, but no readable total amount was found on the uploaded proof. Please provide a clear itemized bill or invoice displaying the total amount.`,
              key_inconsistency_or_gap:
                "Readable total amount missing from uploaded proof for custom cap verification.",
            },
            "Request itemized bill or invoice clearly showing the total amount."
          );
        }

        if (parsedAmount > compiled.max_claim_amount) {
          ruleChecks.push({
            step: "Custom Claim Cap Check",
            status: "failed",
            detail: `Proof amount ($${parsedAmount.toFixed(2)}) exceeds compiled policy cap ($${compiled.max_claim_amount.toFixed(2)}).`,
          });
          return withTrace(
            {
              decision: "reject",
              reason_code: "CUSTOM_POLICY_CAP_EXCEEDED",
              evidence_ids: customEvidenceIds,
              missing_fields: [],
              explanation: `Verified proof shows an amount of $${parsedAmount.toFixed(2)}, which exceeds the compiled maximum cap of $${compiled.max_claim_amount.toFixed(2)} under custom policy ${compiled.policy_id}. Because the verified claim amount exceeds the policy limit, the request is rejected.`,
              key_inconsistency_or_gap: `Claim amount ($${parsedAmount.toFixed(2)}) exceeds custom policy cap ($${compiled.max_claim_amount.toFixed(2)}).`,
            },
            "Deny claim exceeding custom policy cap or advise partial-credit review."
          );
        }

        ruleChecks.push({
          step: "Custom Claim Cap Check",
          status: "passed",
          detail: `Verified proof amount ($${parsedAmount.toFixed(2)}) is within cap ($${compiled.max_claim_amount.toFixed(2)}).`,
        });
      }

      // Check compiled window days against verified age (record or authentic proof)
      if (compiled.max_window_days !== null) {
        const proofAge = authenticProofs.find(
          (p) => typeof p.extracted_fields.purchase_age_days === "number"
        )?.extracted_fields.purchase_age_days;
        const resolvedAge = purchaseAgeDays ?? proofAge ?? null;

        if (resolvedAge === null) {
          ruleChecks.push({
            step: "Custom Eligibility Window",
            status: "blocked",
            detail: `Policy specifies a ${compiled.max_window_days}-day window, but no date/age could be verified.`,
          });
          return withTrace(
            {
              decision: "request_info",
              reason_code: "MISSING_REQUIRED_PROOF",
              evidence_ids: customEvidenceIds,
              missing_fields: ["proof_purchase_date"],
              explanation: `Compiled custom policy ${compiled.policy_id} requires verifying eligibility within ${compiled.max_window_days} days, but no purchase or event date could be confirmed from the uploaded proof. Please submit a dated bill, invoice, or written order.`,
              key_inconsistency_or_gap:
                "Verified date is missing to evaluate custom policy window.",
            },
            "Request a clearly dated proof document."
          );
        }

        if (resolvedAge > compiled.max_window_days) {
          ruleChecks.push({
            step: "Custom Eligibility Window",
            status: "failed",
            detail: `Verified age (${resolvedAge} days) exceeds custom policy window (${compiled.max_window_days} days).`,
          });
          return withTrace(
            {
              decision: "reject",
              reason_code: "CUSTOM_POLICY_WINDOW_EXCEEDED",
              evidence_ids: customEvidenceIds,
              missing_fields: [],
              explanation: `Verified documentary proof establishes an age of ${resolvedAge} days, exceeding the ${compiled.max_window_days}-day eligibility window defined in custom policy ${compiled.policy_id}. With no verified exception, the request is rejected.`,
              key_inconsistency_or_gap: `Verified age (${resolvedAge} days) exceeds the ${compiled.max_window_days}-day custom policy window.`,
            },
            "Deny request citing custom policy window expiration."
          );
        }

        ruleChecks.push({
          step: "Custom Eligibility Window",
          status: "passed",
          detail: `Verified age (${resolvedAge} days) is within custom policy window (${compiled.max_window_days} days).`,
        });
      }

      if (authenticProofs.length > 0) {
        return withTrace(
          {
            decision: "approve",
            reason_code: "CUSTOM_POLICY_VERIFIED",
            evidence_ids: customEvidenceIds,
            missing_fields: [],
            explanation: `Uploaded documentary proof passed forensic authenticity checks and satisfied all compiled rules of custom B2B policy ${compiled.policy_id}. The request is approved based on verified proof facts.`,
            key_inconsistency_or_gap:
              "None. Authentic proof satisfies all compiled custom policy constraints.",
          },
          `Approve request under compiled custom policy ${compiled.policy_id}.`
        );
      }
    }

    // -----------------------------------------------------------------------
    // GENERIC UNSEEN-DOMAIN DETERMINISTIC RULE EVALUATOR (Fresh Live Cases)
    // -----------------------------------------------------------------------
    const extractedGeneric = extractGenericKeyValueFacts(
      effectivePolicyPacket,
      effectivePolicyPacket.content,
      activeTransactionRecords,
      precedence.supersededRecordIds
    );
    const mergedGenericPolicy = new Map(extractedGeneric.policyFacts);
    for (const [k, entries] of policyEntriesByField.entries()) {
      const existing = mergedGenericPolicy.get(k) ?? [];
      for (const e of entries) {
        if (!existing.some((x) => x.source_id === e.source_id && x.value === e.value)) {
          existing.push(e);
        }
      }
      mergedGenericPolicy.set(k, existing);
    }
    const mergedGenericRecords = new Map(extractedGeneric.recordFacts);
    for (const [k, entries] of recordEntriesByField.entries()) {
      const existing = mergedGenericRecords.get(k) ?? [];
      for (const e of entries) {
        if (!existing.some((x) => x.source_id === e.source_id && x.value === e.value)) {
          existing.push(e);
        }
      }
      mergedGenericRecords.set(k, existing);
    }

    const genericOutcome = evaluateGenericUnseenDomain({
      availablePolicyId,
      policyEntries: mergedGenericPolicy,
      recordEntries: mergedGenericRecords,
      offlineRecords,
      baseEvidenceIds: baseAvailableEvidenceIds,
    });
    if (genericOutcome) {
      ruleChecks.push(...genericOutcome.checks);
      return withTrace(
        {
          decision: genericOutcome.decision,
          reason_code: genericOutcome.reason_code,
          evidence_ids: genericOutcome.evidence_ids,
          missing_fields: genericOutcome.missing_fields,
          explanation: genericOutcome.explanation,
          key_inconsistency_or_gap: genericOutcome.key_inconsistency_or_gap,
        },
        genericOutcome.next_action
      );
    }
  }

  // -------------------------------------------------------------------------
  // FALLBACK WHEN NO APPLICABLE NORMALIZED POLICY RULE WAS EXTRACTED
  // -------------------------------------------------------------------------
  if (offlineRecords.length > 0) {
    return withTrace(
      {
        decision: "request_info",
        reason_code: "REQUIRED_SOURCE_UNAVAILABLE",
        evidence_ids: baseAvailableEvidenceIds,
        missing_fields: ["required_transaction_record"],
        explanation:
          "One or more required transaction records are currently offline, preventing deterministic verification of eligibility. Additional verification is required once the offline records become available.",
        key_inconsistency_or_gap:
          input.extraction.key_inconsistency_or_gap ||
          "Required transaction source is offline.",
      },
      "Wait for offline records to become available."
    );
  }

  return withTrace(
    {
      decision: "escalate",
      reason_code: "UNRESOLVED_CRITICAL_FACT",
      evidence_ids: baseAvailableEvidenceIds,
      missing_fields: [],
      explanation:
        "Verified records and policy rules do not contain sufficient normalized criteria to resolve this request deterministically. The case has been escalated for human policy review.",
      key_inconsistency_or_gap:
        input.extraction.key_inconsistency_or_gap ||
        "Insufficient verified policy criteria for deterministic resolution.",
    },
    "Escalate to human specialist for manual policy review."
  );
}
