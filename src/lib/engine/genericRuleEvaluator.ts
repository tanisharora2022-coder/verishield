import type {
  Decision,
  FactValue,
  PolicyPacket,
  TransactionRecord,
} from "../schemas";

export interface GenericVerifiedEntry {
  value: FactValue;
  source_id: string;
  source_type: "policy_packet" | "verified_record";
}

export interface GenericEvaluationCheck {
  step: string;
  status: "passed" | "blocked" | "failed" | "skipped";
  detail: string;
}

export interface GenericEvaluationOutcome {
  decision: Decision;
  reason_code: string;
  evidence_ids: string[];
  missing_fields: string[];
  explanation: string;
  key_inconsistency_or_gap: string;
  next_action: string;
  checks: GenericEvaluationCheck[];
}

interface ParsedRuleConstraint {
  kind: "max" | "min" | "bool_required" | "exact_string";
  policyKey: string;
  metricCandidates: string[];
  expectedNumber?: number;
  expectedBoolean?: boolean;
  expectedString?: string;
  sourceId: string;
}

const KNOWN_CONTROL_KEYS = new Set([
  "records_conflict",
  "exception_register_status",
  "exception_extension_days",
  "waiver_status",
  "waiver_register_status",
  "exception_status",
]);

function normalizeBool(v: FactValue): boolean | null {
  if (typeof v === "boolean") return v;
  if (typeof v === "string") {
    const s = v.trim().toLowerCase();
    if (["true", "yes", "verified", "confirmed", "approved", "present", "active", "passed", "valid"].includes(s)) {
      return true;
    }
    if (["false", "no", "unverified", "denied", "missing", "none", "absent", "failed", "invalid", "not_verified", "not_present", "expired"].includes(s)) {
      return false;
    }
  }
  return null;
}

function normalizeUnavailableString(v: FactValue): boolean {
  if (typeof v !== "string") return false;
  const s = v.trim().toLowerCase();
  return ["unavailable", "offline", "unknown", "pending", "unresolved"].includes(s);
}

function normalizeNum(v: FactValue): number | null {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string") {
    const cleaned = v.replace(/[$,€£₹,\s]/g, "");
    const n = Number(cleaned);
    if (Number.isFinite(n) && cleaned.length > 0) return n;
  }
  return null;
}

/**
 * Deterministically extracts generic `snake_case_key = value` or `snake_case_key: value`
 * key-value pairs from authoritative policy packets and available transaction records
 * for unseen business domains (insurance, travel, KYC, credit, SaaS, access, etc.).
 */
export function extractGenericKeyValueFacts(
  policyPacket: PolicyPacket,
  effectivePolicyContent: string,
  transactionRecords: readonly TransactionRecord[],
  supersededRecordIds: ReadonlySet<string>
): {
  policyFacts: Map<string, GenericVerifiedEntry[]>;
  recordFacts: Map<string, GenericVerifiedEntry[]>;
} {
  const policyFacts = new Map<string, GenericVerifiedEntry[]>();
  const recordFacts = new Map<string, GenericVerifiedEntry[]>();

  const parseKvFromText = (
    text: string,
    sourceId: string,
    sourceType: "policy_packet" | "verified_record",
    target: Map<string, GenericVerifiedEntry[]>
  ) => {
    const recordKv = (rawKey: string, rawVal: string) => {
      const key = rawKey.toLowerCase();
      let parsedVal: FactValue;
      if (/^(?:true|false)$/i.test(rawVal)) {
        parsedVal = rawVal.toLowerCase() === "true";
      } else if (/^\$?[0-9]+(?:\.[0-9]+)?$/.test(rawVal)) {
        parsedVal = Number(rawVal.replace(/^\$/, ""));
      } else {
        parsedVal = rawVal.toLowerCase();
      }

      const list = target.get(key) ?? [];
      const exists = list.some(
        (e) => e.source_id === sourceId && e.value === parsedVal
      );
      if (!exists) {
        list.push({ value: parsedVal, source_id: sourceId, source_type: sourceType });
        target.set(key, list);
      }
    };

    // Pass 1: Explicit `key = value` (never swallowed by prose headers like "LOAN POLICY:")
    const eqRegex =
      /\b([a-z][a-z0-9_]{1,48})\s*=\s*(true|false|\$?[0-9]+(?:\.[0-9]+)?|[a-z][a-z0-9_-]{1,40})\b/gi;
    for (const m of text.matchAll(eqRegex)) {
      recordKv(m[1], m[2].trim());
    }

    // Pass 2: Structured `snake_case_key: value` (requires underscore so headers like "POLICY:" never match)
    const colonRegex =
      /\b([a-z][a-z0-9_]*_[a-z0-9_]+)\s*:\s*(true|false|\$?[0-9]+(?:\.[0-9]+)?|[a-z][a-z0-9_-]{1,40})\b/gi;
    for (const m of text.matchAll(colonRegex)) {
      recordKv(m[1], m[2].trim());
    }
  };

  if (policyPacket.availability === "available") {
    parseKvFromText(
      effectivePolicyContent,
      policyPacket.id,
      "policy_packet",
      policyFacts
    );
  }

  for (const rec of transactionRecords) {
    if (rec.availability !== "available") continue;
    if (supersededRecordIds.has(rec.id)) continue;
    parseKvFromText(rec.content, rec.id, "verified_record", recordFacts);
  }

  return { policyFacts, recordFacts };
}

function buildConstraintsFromPolicy(
  policyEntries: Map<string, GenericVerifiedEntry[]>
): ParsedRuleConstraint[] {
  const constraints: ParsedRuleConstraint[] = [];

  for (const [key, entries] of policyEntries.entries()) {
    if (KNOWN_CONTROL_KEYS.has(key)) continue;
    const entry = entries[0];
    if (!entry) continue;

    // 1. Max constraints: max_*, *_max, *_limit, *_cap, *_window_days, *_window_hours
    if (
      key.startsWith("max_") ||
      key.endsWith("_max") ||
      key.endsWith("_limit") ||
      key.endsWith("_cap") ||
      key.endsWith("_window_days") ||
      key.endsWith("_window_hours")
    ) {
      const num = normalizeNum(entry.value);
      if (num !== null) {
        const base = key
          .replace(/^max_/, "")
          .replace(/_(?:max|limit|cap)$/, "")
          .replace(/_window_days$/, "_age_days")
          .replace(/_window_hours$/, "_hours");
        const candidates = Array.from(
          new Set([
            base,
            key.replace(/^max_/, ""),
            ...(key.endsWith("_window_days")
              ? [
                  base,
                  key.replace(/_window_days$/, "_days"),
                  "claim_age_days",
                  "purchase_age_days",
                  "elapsed_days",
                  "days_since_event",
                ]
              : []),
            ...(key.endsWith("_window_hours")
              ? [
                  base,
                  "elapsed_hours",
                  "hours_since_booking",
                  "cancellation_hours",
                ]
              : []),
            ...(key.includes("amount") || key.endsWith("_cap") || key.endsWith("_limit")
              ? [base, "claim_amount", "requested_amount", "expense_amount", "total_amount"]
              : []),
          ])
        );
        constraints.push({
          kind: "max",
          policyKey: key,
          metricCandidates: candidates,
          expectedNumber: num,
          sourceId: entry.source_id,
        });
        continue;
      }
    }

    // 2. Min constraints: min_*, minimum_*
    if (key.startsWith("min_") || key.startsWith("minimum_")) {
      const num = normalizeNum(entry.value);
      if (num !== null) {
        const base = key.replace(/^(?:minimum|min)_/, "");
        constraints.push({
          kind: "min",
          policyKey: key,
          metricCandidates: [base],
          expectedNumber: num,
          sourceId: entry.source_id,
        });
        continue;
      }
    }

    // 3. Boolean prerequisite: *_required = true OR boolean policy rule = true
    if (key.endsWith("_required") || typeof entry.value === "boolean") {
      const boolVal = normalizeBool(entry.value);
      if (boolVal === true) {
        const base = key.replace(/_required$/, "");
        constraints.push({
          kind: "bool_required",
          policyKey: key,
          metricCandidates: Array.from(
            new Set([
              base,
              `${base}_status`,
              `${base}_verified`,
              `${base}_present`,
              key,
            ])
          ),
          expectedBoolean: true,
          sourceId: entry.source_id,
        });
        continue;
      }
    }

    // 4. Required exact-match string constraint: required_* = <value>
    if (key.startsWith("required_") && typeof entry.value === "string") {
      const base = key.replace(/^required_/, "");
      constraints.push({
        kind: "exact_string",
        policyKey: key,
        metricCandidates: Array.from(
          new Set([base, `${base}_status`, `account_${base}`, `member_${base}`])
        ),
        expectedString: entry.value.trim().toLowerCase(),
        sourceId: entry.source_id,
      });
    }
  }

  return constraints;
}

/**
 * Pure deterministic evaluator for unseen / Fresh Live Case policy domains.
 * Evaluates extracted policy constraints (max/min thresholds, boolean prerequisites,
 * exact tier/status matches, and verified waiver/exception overrides) strictly against
 * verified authoritative records. Never allows requester_claim facts to satisfy rules.
 */
export function evaluateGenericUnseenDomain(params: {
  availablePolicyId: string;
  policyEntries: Map<string, GenericVerifiedEntry[]>;
  recordEntries: Map<string, GenericVerifiedEntry[]>;
  offlineRecords: readonly TransactionRecord[];
  baseEvidenceIds: readonly string[];
}): GenericEvaluationOutcome | null {
  const constraints = buildConstraintsFromPolicy(params.policyEntries);
  if (constraints.length === 0) return null;

  const checks: GenericEvaluationCheck[] = [];
  const usedEvidenceIds = new Set<string>([params.availablePolicyId]);
  const missingFields: string[] = [];
  const violations: string[] = [];

  const findRecordEntry = (
    candidates: readonly string[]
  ): { field: string; entry: GenericVerifiedEntry } | null => {
    for (const field of candidates) {
      const entries = params.recordEntries.get(field);
      if (entries && entries.length > 0) {
        return { field, entry: entries[0] };
      }
    }
    return null;
  };

  for (const c of constraints) {
    const match = findRecordEntry(c.metricCandidates);
    if (!match) {
      const missingName = c.metricCandidates[0] ?? c.policyKey;
      missingFields.push(missingName);
      checks.push({
        step: `Rule Check (${c.policyKey})`,
        status: "blocked",
        detail: `Required verified fact "${missingName}" is missing from available records.`,
      });
      continue;
    }

    usedEvidenceIds.add(match.entry.source_id);

    if (normalizeUnavailableString(match.entry.value)) {
      missingFields.push(`${match.field}_verification`);
      checks.push({
        step: `Rule Check (${c.policyKey})`,
        status: "blocked",
        detail: `Verified field "${match.field}" is currently ${String(match.entry.value)}.`,
      });
      continue;
    }

    if (c.kind === "max" && c.expectedNumber !== undefined) {
      const actual = normalizeNum(match.entry.value);
      if (actual === null) {
        missingFields.push(match.field);
        continue;
      }
      if (actual > c.expectedNumber) {
        violations.push(
          `${match.field} (${actual}) exceeds policy limit ${c.policyKey} (${c.expectedNumber})`
        );
        checks.push({
          step: `Rule Check (${c.policyKey})`,
          status: "failed",
          detail: `Verified ${match.field} (${actual}) exceeds maximum allowed ${c.expectedNumber}.`,
        });
      } else {
        checks.push({
          step: `Rule Check (${c.policyKey})`,
          status: "passed",
          detail: `Verified ${match.field} (${actual}) <= ${c.expectedNumber}.`,
        });
      }
    } else if (c.kind === "min" && c.expectedNumber !== undefined) {
      const actual = normalizeNum(match.entry.value);
      if (actual === null) {
        missingFields.push(match.field);
        continue;
      }
      if (actual < c.expectedNumber) {
        violations.push(
          `${match.field} (${actual}) is below minimum ${c.policyKey} (${c.expectedNumber})`
        );
        checks.push({
          step: `Rule Check (${c.policyKey})`,
          status: "failed",
          detail: `Verified ${match.field} (${actual}) is below minimum required ${c.expectedNumber}.`,
        });
      } else {
        checks.push({
          step: `Rule Check (${c.policyKey})`,
          status: "passed",
          detail: `Verified ${match.field} (${actual}) >= ${c.expectedNumber}.`,
        });
      }
    } else if (c.kind === "bool_required") {
      const actual = normalizeBool(match.entry.value);
      if (actual === null) {
        missingFields.push(match.field);
        continue;
      }
      if (!actual) {
        violations.push(
          `Required condition ${c.policyKey} not satisfied (${match.field} = ${String(match.entry.value)})`
        );
        checks.push({
          step: `Rule Check (${c.policyKey})`,
          status: "failed",
          detail: `Verified ${match.field} is ${String(match.entry.value)} (required: true/verified).`,
        });
      } else {
        checks.push({
          step: `Rule Check (${c.policyKey})`,
          status: "passed",
          detail: `Verified ${match.field} satisfies ${c.policyKey}.`,
        });
      }
    } else if (c.kind === "exact_string" && c.expectedString !== undefined) {
      const actual = String(match.entry.value).trim().toLowerCase();
      if (actual !== c.expectedString) {
        violations.push(
          `${match.field} ("${actual}") does not match required "${c.expectedString}"`
        );
        checks.push({
          step: `Rule Check (${c.policyKey})`,
          status: "failed",
          detail: `Verified ${match.field} is "${actual}", required "${c.expectedString}".`,
        });
      } else {
        checks.push({
          step: `Rule Check (${c.policyKey})`,
          status: "passed",
          detail: `Verified ${match.field} matches required "${c.expectedString}".`,
        });
      }
    }
  }

  // Check if a verified exception/waiver register explicitly covers a violation
  if (violations.length > 0) {
    const waiverMatch = findRecordEntry([
      "exception_register_status",
      "waiver_register_status",
      "waiver_status",
      "exception_status",
    ]);
    if (waiverMatch) {
      usedEvidenceIds.add(waiverMatch.entry.source_id);
      const waiverStr = String(waiverMatch.entry.value).trim().toLowerCase();
      if (
        [
          "confirmed_extension",
          "confirmed_waiver",
          "confirmed_exception",
          "approved",
          "granted",
          "confirmed",
          "true",
        ].includes(waiverStr)
      ) {
        checks.push({
          step: "Exception / Waiver Register",
          status: "passed",
          detail: `Verified ${waiverMatch.field} = ${waiverStr} explicitly covers policy exception.`,
        });
        return {
          decision: "approve",
          reason_code: "VERIFIED_POLICY_EXCEPTION",
          evidence_ids: Array.from(usedEvidenceIds),
          missing_fields: [],
          explanation: `Although standard policy constraint(s) were exceeded (${violations[0]}), authoritative record ${waiverMatch.entry.source_id} confirms a valid waiver/exception (${waiverStr}). The request is approved based on verified exception records.`,
          key_inconsistency_or_gap: `Standard threshold exceeded (${violations[0]}), overridden by verified ${waiverMatch.field}=${waiverStr}.`,
          next_action: "Approve request citing verified exception/waiver register entry.",
          checks,
        };
      }
      if (normalizeUnavailableString(waiverMatch.entry.value)) {
        return {
          decision: "request_info",
          reason_code: "REQUIRED_SOURCE_UNAVAILABLE",
          evidence_ids: Array.from(usedEvidenceIds),
          missing_fields: [`${waiverMatch.field}_verification`],
          explanation: `Standard policy criteria were not met (${violations[0]}), and the exception/waiver register is currently unavailable (${waiverStr}). The request cannot be rejected until the register is restored.`,
          key_inconsistency_or_gap: `${violations[0]}, and ${waiverMatch.field} is unavailable.`,
          next_action: "Hold request until exception/waiver register comes back online.",
          checks,
        };
      }
    } else if (params.offlineRecords.length > 0) {
      return {
        decision: "request_info",
        reason_code: "REQUIRED_SOURCE_UNAVAILABLE",
        evidence_ids: Array.from(usedEvidenceIds),
        missing_fields: ["offline_register_verification"],
        explanation: `Standard policy criteria were exceeded (${violations[0]}), but one or more authoritative verification records are currently offline. Verification is required before a final denial can be issued.`,
        key_inconsistency_or_gap: `${violations[0]}, and a required register is offline.`,
        next_action: "Hold request until offline authoritative register is restored.",
        checks,
      };
    }

    return {
      decision: "reject",
      reason_code: "POLICY_REQUIREMENT_NOT_MET",
      evidence_ids: Array.from(usedEvidenceIds),
      missing_fields: [],
      explanation: `Authoritative verification records confirm that governing policy requirements were not satisfied: ${violations.join("; ")}. With no verified exception covering the request, the claim is rejected.`,
      key_inconsistency_or_gap: violations.join("; "),
      next_action: "Notify requester of unmet policy criteria citing verified evidence IDs.",
      checks,
    };
  }

  if (missingFields.length > 0) {
    const isOffline = params.offlineRecords.length > 0;
    return {
      decision: "request_info",
      reason_code: isOffline
        ? "REQUIRED_SOURCE_UNAVAILABLE"
        : "MISSING_REQUIRED_PROOF",
      evidence_ids: Array.from(
        new Set([...usedEvidenceIds, ...params.baseEvidenceIds])
      ),
      missing_fields: Array.from(new Set(missingFields)),
      explanation: isOffline
        ? `Required verification data (${missingFields.join(", ")}) could not be confirmed because one or more authoritative records are offline. Verification is needed once the source is available.`
        : `Required policy criteria (${missingFields.join(", ")}) are missing from available verified records. Additional verified proof is required before issuing a final decision.`,
      key_inconsistency_or_gap: `Missing verified fields required by policy: ${missingFields.join(", ")}.`,
      next_action: `Request verified evidence for: ${missingFields.join(", ")}.`,
      checks,
    };
  }

  return {
    decision: "approve",
    reason_code: "VERIFIED_POLICY_COMPLIANCE",
    evidence_ids: Array.from(usedEvidenceIds),
    missing_fields: [],
    explanation: `All ${constraints.length} verified policy requirement(s) were deterministically checked and satisfied by authoritative records. The request is approved based strictly on verified evidence.`,
    key_inconsistency_or_gap:
      "None. All governing policy constraints satisfied by verified records.",
    next_action: "Proceed with approved action citing verified evidence IDs.",
    checks,
  };
}
