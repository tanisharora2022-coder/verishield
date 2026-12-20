"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import {
  AlertCircle,
  AlertOctagon,
  AlertTriangle,
  Bot,
  CheckCircle2,
  Clock,
  FileSearch,
  FileText,
  HelpCircle,
  History,
  Paperclip,
  Quote,
  RotateCcw,
  ScanSearch,
  SendHorizontal,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  TerminalSquare,
  User,
  X,
  XCircle,
} from "lucide-react";
import { DecisionBadge } from "@/components/ui/DecisionBadge";
import { FlagChip } from "@/components/ui/FlagChip";
import { StatusPill } from "@/components/ui/StatusPill";
import {
  evaluateCaseApi,
  type DecisionTracePayload,
} from "@/lib/api/evaluate";
import {
  getDefaultManagedPolicies,
  loadFrontendPolicies,
  POLICY_STORAGE_KEY,
  type ManagedPolicy,
} from "@/lib/client/policyStore";
import type {
  EvaluateOutput,
  EvaluateRequest,
  ProofAnalysisResult,
  ProofAttachment,
  ProofAuthenticityStatus,
} from "@/lib/schemas";

interface UploadedProofItem {
  attachment: ProofAttachment;
  previewUrl: string;
}

const ALLOWED_MIME_TYPES = new Set([
  "application/pdf",
  "image/png",
  "image/jpeg",
]);
const MAX_FILE_BYTES = 4 * 1024 * 1024;
const MAX_FILES = 3;

interface EvaluatedTurn {
  id: string;
  userMessage: string;
  attachedFilenames: string[];
  mergedPriorProofCount: number;
  policyUsed: ManagedPolicy;
  result?: {
    data: EvaluateOutput;
    scrubbedMessage: string | null;
    proofAnalyses: ProofAnalysisResult[];
    decisionTrace: DecisionTracePayload | null;
  };
  error?: {
    title: string;
    message: string;
    details?: Array<{ path: string; message: string }>;
  };
}

const AUTH_META: Record<
  ProofAuthenticityStatus,
  { label: string; badgeClass: string; icon: typeof ShieldCheck }
> = {
  authentic_likely: {
    label: "Verified Authentic",
    badgeClass: "border-emerald-200 bg-emerald-50 text-emerald-800",
    icon: ShieldCheck,
  },
  suspected_ai_generated: {
    label: "Suspected AI-Generated",
    badgeClass: "border-rose-200 bg-rose-50 text-rose-800",
    icon: ShieldAlert,
  },
  suspected_tampered_or_patched: {
    label: "Suspected Tampered / Self-Authored",
    badgeClass: "border-rose-200 bg-rose-50 text-rose-800",
    icon: AlertTriangle,
  },
  inconclusive: {
    label: "Authenticity Inconclusive",
    badgeClass: "border-amber-200 bg-amber-50 text-amber-800",
    icon: HelpCircle,
  },
};

function formatFieldLabel(field: string): string {
  return field
    .replace(/_/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

function getDecisionRationale(
  data: EvaluateOutput,
  nextAction?: string
): {
  heading: string;
  why: string;
  nextStep: string;
} | null {
  if (data.decision === "escalate") {
    const whyByCode: Record<string, string> = {
      SUSPECTED_FORGED_OR_AI_PROOF:
        "Forensic inspection detected signs of AI generation, digital patching, self-authored Word/Docs/PDF editing, broken receipt math, or a spoofed file header. VeriShield never auto-approves or auto-rejects potentially altered documents—a human specialist must review the original proof.",
      STOCK_OR_SAMPLE_TEMPLATE_PROOF:
        "A stock-photo watermark or internet sample/template placeholder was detected on the uploaded proof. Sample templates cannot establish a genuine transaction, so this request is routed to a human fraud reviewer.",
      DUPLICATE_REUSED_PROOF:
        "This exact file (matching SHA-256 fingerprint) was already submitted in another case. To prevent duplicate or copied claims, a human specialist must inspect both cases before any action is taken.",
      MERCHANT_MISMATCH_WITH_POLICY:
        "The merchant shown on the uploaded receipt does not match the organization governing this policy. A reviewer must verify whether an external or unrelated receipt was attached.",
      RECEIPT_MISMATCH_WITH_CLAIM:
        "The order ID or purchase amount stated in the request contradicts the values read from the uploaded receipt. Automated verdicts are paused whenever the stated claim and proof disagree.",
      RECEIPT_MISMATCH_WITH_RECORD:
        "The uploaded receipt directly contradicts the authoritative company transaction record. A human specialist must reconcile this mismatch before issuing a final outcome.",
      CONFLICTING_VERIFIED_RECORDS:
        "Two equal-authority company records directly contradict each other and cannot be resolved deterministically without human reconciliation.",
      AMBIGUOUS_POLICY:
        "The governing policy contains conflicting rule definitions that require a policy owner to clarify before a decision can be finalized.",
      PROOF_VERIFICATION_UNAVAILABLE:
        "Multimodal proof authenticity verification could not complete reliably. Rather than guessing, VeriShield safely escalates the case for manual inspection.",
      AI_ANALYSIS_UNAVAILABLE:
        "Upstream structured analysis was temporarily unavailable. Rather than fabricating an approval or rejection, VeriShield holds the request for human review.",
    };

    return {
      heading: "Why We Escalated This Request",
      why:
        whyByCode[data.reason_code] ??
        "A material conflict, anomaly, or forensic verification risk prevented an automated decision, so this case has been routed to a human specialist.",
      nextStep:
        nextAction ??
        "A human policy & fraud specialist will manually inspect the evidence and finalize the outcome.",
    };
  }

  if (data.decision === "request_info") {
    const whyByCode: Record<string, string> = {
      REQUIRED_SOURCE_UNAVAILABLE:
        "A required verification register or authoritative record is currently offline. VeriShield never rejects a customer merely because a backend source is unavailable—your request is paused until the source is verified.",
      PROOF_AUTHENTICITY_INCONCLUSIVE:
        "The uploaded proof was too blurry, cropped, or low-resolution to authenticate reliably. No verdict can pass until a clear, full-frame original bill, invoice, or written order is provided.",
      MISSING_REQUIRED_PROOF:
        "One or more mandatory facts or documentary proofs required by the governing policy could not be verified yet. Supplying the missing information lets VeriShield complete a fair decision.",
    };

    const missingSummary =
      data.missing_fields.length > 0
        ? `Needed: ${data.missing_fields.map(formatFieldLabel).join(", ")}.`
        : "";

    return {
      heading: "Why We Are Requesting More Information",
      why:
        whyByCode[data.reason_code] ??
        "Additional verified evidence is required before a final approval or rejection can be made under the governing policy.",
      nextStep:
        nextAction ??
        (missingSummary ||
          "Attach a clear original receipt, invoice, or written approval in your next reply to continue."),
    };
  }

  return null;
}

function ProofForensicsCard({
  analysis,
}: {
  analysis: ProofAnalysisResult;
}) {
  const meta = AUTH_META[analysis.authenticity_status];
  const Icon = meta.icon;
  const fields = analysis.extracted_fields;

  const extractedList: Array<[string, string]> = [];
  if (fields.merchant) extractedList.push(["Merchant", fields.merchant]);
  if (fields.order_id) extractedList.push(["Order ID", fields.order_id]);
  if (fields.date_text) extractedList.push(["Date", fields.date_text]);
  if (typeof fields.purchase_age_days === "number") {
    extractedList.push(["Purchase Age", `${fields.purchase_age_days} days`]);
  }
  if (fields.subtotal_amount) {
    extractedList.push(["Subtotal", fields.subtotal_amount]);
  }
  if (fields.tax_amount) extractedList.push(["Tax", fields.tax_amount]);
  if (fields.total_amount) extractedList.push(["Total", fields.total_amount]);
  if (typeof fields.shows_damage === "boolean") {
    extractedList.push(["Damage Visible", fields.shows_damage ? "Yes" : "No"]);
  }
  if (fields.issuer_software) {
    extractedList.push(["Issuer Software", fields.issuer_software]);
  }
  if (typeof fields.is_self_authored_text === "boolean") {
    extractedList.push([
      "Document Origin",
      fields.is_self_authored_text
        ? "Self-Authored / Word Doc"
        : "Commercial / Issued",
    ]);
  } else if (typeof fields.has_commercial_markers === "boolean") {
    extractedList.push([
      "Commercial Structure",
      fields.has_commercial_markers ? "Verified Issued Layout" : "Missing Markers",
    ]);
  }

  return (
    <div className="animate-card-pop pearl-card rounded-2xl border border-indigo-200/70 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-indigo-100 pb-3">
        <div>
          <p className="font-mono text-[10px] font-semibold tracking-wider text-indigo-700 uppercase">
            Document Forensics · Pixel, Math &amp; Origin Check
          </p>
          <p className="mt-0.5 text-xs text-[#5c6788]">
            {analysis.filename} · {analysis.document_type.replace("_", " ")} ·
            confidence: {analysis.authenticity_confidence}
          </p>
        </div>
        <span
          className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${meta.badgeClass}`}
        >
          <Icon className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{meta.label}</span>
        </span>
      </div>

      <div className="mt-3 space-y-3">
        <div className="flex items-start gap-2 text-xs leading-relaxed text-[#25304d]">
          <FileSearch
            className="mt-0.5 h-4 w-4 shrink-0 text-indigo-600"
            aria-hidden="true"
          />
          <p>{analysis.extracted_summary}</p>
        </div>

        {analysis.forensic_metrics && (
          <div className="grid grid-cols-2 gap-2 rounded-xl border border-indigo-100 bg-indigo-50/50 p-2.5 font-mono text-[10px] sm:grid-cols-3 lg:grid-cols-6">
            <div>
              <span className="block text-slate-500 uppercase">Header</span>
              <span
                className={
                  analysis.forensic_metrics.header_valid
                    ? "font-semibold text-emerald-700"
                    : "font-semibold text-rose-700"
                }
              >
                {analysis.forensic_metrics.header_valid ? "Valid" : "Mismatch"}
              </span>
            </div>
            <div>
              <span className="block text-slate-500 uppercase">Metadata</span>
              <span className="font-semibold text-[#14192e]">
                {analysis.forensic_metrics.exif_present ? "Present" : "Stripped"}
              </span>
            </div>
            <div>
              <span className="block text-slate-500 uppercase">JPEG DQT</span>
              <span className="font-semibold text-[#14192e]">
                {analysis.forensic_metrics.dqt_table_count}
              </span>
            </div>
            <div>
              <span className="block text-slate-500 uppercase">Entropy Var</span>
              <span className="font-semibold text-[#14192e]">
                {analysis.forensic_metrics.entropy_variance.toFixed(2)}
              </span>
            </div>
            <div>
              <span className="block text-slate-500 uppercase">Receipt Math</span>
              <span
                className={
                  analysis.forensic_metrics.math_verified === "mismatch"
                    ? "font-semibold text-rose-700"
                    : analysis.forensic_metrics.math_verified === "passed"
                      ? "font-semibold text-emerald-700"
                      : "text-slate-500"
                }
              >
                {analysis.forensic_metrics.math_verified}
              </span>
            </div>
            <div>
              <span className="block text-slate-500 uppercase">Date Check</span>
              <span
                className={
                  analysis.forensic_metrics.date_verified === "future_date"
                    ? "font-semibold text-rose-700"
                    : analysis.forensic_metrics.date_verified === "passed"
                      ? "font-semibold text-emerald-700"
                      : "text-slate-500"
                }
              >
                {analysis.forensic_metrics.date_verified}
              </span>
            </div>
            {(analysis.forensic_metrics.stock_or_sample_detected ||
              analysis.forensic_metrics.duplicate_proof_reuse ||
              analysis.forensic_metrics.sha256_prefix) && (
              <div className="col-span-2 flex flex-wrap items-center gap-2 border-t border-indigo-200/70 pt-2 sm:col-span-3 lg:col-span-6">
                {analysis.forensic_metrics.sha256_prefix && (
                  <span className="rounded-md bg-white/80 px-2 py-0.5 text-[10px] text-slate-600">
                    SHA-256: {analysis.forensic_metrics.sha256_prefix}
                  </span>
                )}
                {analysis.forensic_metrics.stock_or_sample_detected && (
                  <span className="rounded-md bg-rose-100 px-2 py-0.5 text-[10px] font-semibold text-rose-700">
                    Stock / Sample Template Flagged
                  </span>
                )}
                {analysis.forensic_metrics.duplicate_proof_reuse && (
                  <span className="rounded-md bg-rose-100 px-2 py-0.5 text-[10px] font-semibold text-rose-700">
                    Duplicate Proof Reuse Detected
                  </span>
                )}
              </div>
            )}
          </div>
        )}

        {extractedList.length > 0 && (
          <dl className="grid grid-cols-2 gap-2.5 rounded-xl border border-slate-200/80 bg-white p-3 sm:grid-cols-4">
            {extractedList.map(([label, val]) => (
              <div key={label}>
                <dt className="font-mono text-[10px] tracking-wide text-slate-400 uppercase">
                  {label}
                </dt>
                <dd className="mt-0.5 truncate font-mono text-xs font-semibold text-[#14192e]">
                  {val}
                </dd>
              </div>
            ))}
          </dl>
        )}

        {analysis.citations && analysis.citations.length > 0 && (
          <div>
            <p className="mb-1.5 flex items-center gap-1.5 font-mono text-[10px] font-semibold tracking-wider text-indigo-700 uppercase">
              <Quote className="h-3 w-3" aria-hidden="true" />
              <span>Grounded Document Citations</span>
            </p>
            <ul className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
              {analysis.citations.map((cit, idx) => (
                <li
                  key={`${cit.field}-${idx}`}
                  className="rounded-lg border border-indigo-200/70 bg-indigo-50/45 px-2.5 py-1.5 text-[11px]"
                >
                  <div className="flex items-center justify-between gap-2 font-mono text-[10px] text-indigo-700 uppercase">
                    <span>{cit.field}</span>
                    {cit.region && (
                      <span className="text-slate-500">{cit.region}</span>
                    )}
                  </div>
                  <p className="mt-0.5 font-mono text-[#14192e]">
                    &ldquo;{cit.quote}&rdquo;
                  </p>
                </li>
              ))}
            </ul>
          </div>
        )}

        {analysis.forensic_signals.length > 0 && (
          <div>
            <p className="mb-1.5 font-mono text-[10px] font-semibold tracking-wider text-slate-500 uppercase">
              Forensic Signals
            </p>
            <ul className="space-y-1 text-xs text-[#374263]">
              {analysis.forensic_signals.map((sig, idx) => (
                <li key={idx} className="flex items-start gap-1.5">
                  <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-indigo-500" />
                  <span>{sig}</span>
                </li>
              ))}
            </ul>
          </div>
        )}

        <p className="border-t border-slate-100 pt-2 text-[11px] text-slate-500">
          {analysis.forensic_caveat}
        </p>
      </div>
    </div>
  );
}

export interface PolicyAssistantProps {
  stageMode?: boolean;
  preselectedTopicId?: string | null;
  onOpenSettings?: () => void;
}

export function PolicyAssistant({
  stageMode = false,
  preselectedTopicId = null,
  onOpenSettings,
}: PolicyAssistantProps = {}) {
  const searchParams = useSearchParams();
  const initialTopicParam = preselectedTopicId ?? searchParams.get("topic");

  const [policies, setPolicies] = useState<ManagedPolicy[]>(() =>
    getDefaultManagedPolicies()
  );
  const [selectedPolicyId, setSelectedPolicyId] = useState<string | null>(null);
  const [messageInput, setMessageInput] = useState("");
  const [proofs, setProofs] = useState<UploadedProofItem[]>([]);
  const [retainedProofs, setRetainedProofs] = useState<UploadedProofItem[]>([]);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [isEvaluating, setIsEvaluating] = useState(false);
  const [turns, setTurns] = useState<EvaluatedTurn[]>([]);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const bottomAnchorRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const syncPolicies = () => {
      const loaded = loadFrontendPolicies();
      setPolicies(loaded);
      if (initialTopicParam) {
        const match = loaded.find(
          (p) =>
            p.id.toLowerCase() === initialTopicParam.toLowerCase() ||
            p.topicLabel.toLowerCase() === initialTopicParam.toLowerCase()
        );
        if (match) {
          setSelectedPolicyId(match.id);
        }
      }
    };
    syncPolicies();

    const onStorage = (e: StorageEvent) => {
      if (!e.key || e.key === POLICY_STORAGE_KEY) syncPolicies();
    };
    window.addEventListener("storage", onStorage);
    window.addEventListener("verishield:policies-updated", syncPolicies);
    return () => {
      window.removeEventListener("storage", onStorage);
      window.removeEventListener("verishield:policies-updated", syncPolicies);
    };
  }, [initialTopicParam]);

  const selectedPolicy = useMemo(
    () => policies.find((p) => p.id === selectedPolicyId) ?? null,
    [policies, selectedPolicyId]
  );

  useEffect(() => {
    if (turns.length > 0 || isEvaluating) {
      bottomAnchorRef.current?.scrollIntoView({ behavior: "smooth" });
    }
  }, [turns, isEvaluating]);

  const handleSelectTopic = (policy: ManagedPolicy) => {
    setSelectedPolicyId(policy.id);
    setTurns([]);
    setMessageInput("");
    setProofs([]);
    setRetainedProofs([]);
    setUploadError(null);
  };

  const handleResetChat = () => {
    setSelectedPolicyId(null);
    setTurns([]);
    setMessageInput("");
    setProofs([]);
    setRetainedProofs([]);
    setUploadError(null);
  };

  const availableUploadSlots = Math.max(
    0,
    MAX_FILES - retainedProofs.length - proofs.length
  );

  const handleFilesSelected = async (fileList: FileList | null | undefined) => {
    setUploadError(null);
    if (!fileList || fileList.length === 0) return;

    if (availableUploadSlots <= 0) {
      setUploadError(
        `Maximum ${MAX_FILES} proof files allowed per thread (including retained follow-up files).`
      );
      return;
    }

    const picked = Array.from(fileList).slice(0, availableUploadSlots);
    const added: UploadedProofItem[] = [];

    for (let i = 0; i < picked.length; i += 1) {
      const file = picked[i];
      if (!ALLOWED_MIME_TYPES.has(file.type)) {
        setUploadError(
          `"${file.name}" is not supported. Please attach PDF, PNG, or JPEG.`
        );
        continue;
      }
      if (file.size > MAX_FILE_BYTES) {
        setUploadError(`"${file.name}" exceeds the 4 MB maximum file size.`);
        continue;
      }

      const dataUrl = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () =>
          resolve(typeof reader.result === "string" ? reader.result : "");
        reader.onerror = () => reject(new Error("Read failed"));
        reader.readAsDataURL(file);
      }).catch(() => "");

      const commaIdx = dataUrl.indexOf(",");
      if (commaIdx === -1) {
        setUploadError(`Could not read "${file.name}".`);
        continue;
      }

      const base64Data = dataUrl.slice(commaIdx + 1);
      const nextNum =
        retainedProofs.length + proofs.length + added.length + 1;
      const prefix = file.type === "application/pdf" ? "PROOF-PDF" : "PROOF-IMG";
      const id = `${prefix}-0${nextNum}`;

      added.push({
        attachment: {
          id,
          filename: file.name,
          mime_type: file.type as ProofAttachment["mime_type"],
          base64_data: base64Data,
        },
        previewUrl: dataUrl,
      });
    }

    if (added.length > 0) {
      setProofs((prev) => [...prev, ...added]);
    }
    if (fileInputRef.current) fileInputRef.current.value = "";
  };

  const handleSubmitIssue = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedPolicy || isEvaluating) return;

    const trimmed = messageInput.trim();
    if (!trimmed) {
      setUploadError("Please describe your issue before submitting.");
      return;
    }

    const combinedProofItems = [...retainedProofs, ...proofs].slice(
      0,
      MAX_FILES
    );

    if (combinedProofItems.length === 0) {
      setUploadError(
        "Supporting proof is required before a verdict can be issued. Please attach a bill, written order, or invoice (PDF, PNG, or JPEG)."
      );
      return;
    }

    setUploadError(null);

    const normalizedAttachments: ProofAttachment[] = combinedProofItems.map(
      (item, index) => {
        const prefix =
          item.attachment.mime_type === "application/pdf"
            ? "PROOF-PDF"
            : "PROOF-IMG";
        return {
          ...item.attachment,
          id: `${prefix}-0${index + 1}`,
        };
      }
    );

    const priorMessages = turns.map((t) => t.userMessage).slice(-2);
    const fullCustomerMessage =
      priorMessages.length > 0
        ? `Prior context: ${priorMessages.join(" | ")}\nFollow-up update: ${trimmed}`
        : trimmed;

    const turnId = `CASE-${Date.now().toString(36).toUpperCase()}`;
    const requestPayload: EvaluateRequest = {
      case_id: turnId,
      policy_packet: {
        id: selectedPolicy.id,
        content: selectedPolicy.content,
        availability: selectedPolicy.availability,
      },
      transaction_records: [],
      customer_message: fullCustomerMessage,
      ...(normalizedAttachments.length === 1
        ? { proof_attachment: normalizedAttachments[0] }
        : { proof_attachments: normalizedAttachments }),
    };

    setIsEvaluating(true);
    const newlyAttachedNames = proofs.map((p) => p.attachment.filename);
    const mergedPriorCount = retainedProofs.length;

    const apiResponse = await evaluateCaseApi(requestPayload);

    setIsEvaluating(false);
    setMessageInput("");
    setRetainedProofs(combinedProofItems);
    setProofs([]);

    if (apiResponse.ok) {
      setTurns((prev) => [
        ...prev,
        {
          id: turnId,
          userMessage: trimmed,
          attachedFilenames: newlyAttachedNames,
          mergedPriorProofCount: mergedPriorCount,
          policyUsed: selectedPolicy,
          result: {
            data: apiResponse.data,
            scrubbedMessage: apiResponse.scrubbedMessage,
            proofAnalyses: apiResponse.proofAnalyses,
            decisionTrace: apiResponse.decisionTrace,
          },
        },
      ]);
    } else {
      setTurns((prev) => [
        ...prev,
        {
          id: turnId,
          userMessage: trimmed,
          attachedFilenames: newlyAttachedNames,
          mergedPriorProofCount: mergedPriorCount,
          policyUsed: selectedPolicy,
          error: {
            title: apiResponse.error.title,
            message: apiResponse.error.message,
            details: apiResponse.error.details,
          },
        },
      ]);
    }
  };

  const totalProofsReady = retainedProofs.length + proofs.length;

  return (
    <div
      className={
        stageMode
          ? "mx-auto flex h-full min-h-0 w-full max-w-5xl flex-col"
          : "mx-auto max-w-5xl px-4 pt-8 pb-12 sm:px-6 lg:px-8"
      }
    >
      {/* Unified Pearl Assistant Panel */}
      <div
        className={`pearl-stage-panel flex flex-col overflow-hidden rounded-[28px] border border-white/95 ${
          stageMode ? "min-h-0 flex-1" : ""
        }`}
      >
        {/* Top Bar */}
        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-indigo-950/6 bg-white/55 px-5 py-3">
          <div className="min-w-0">
            <span className="font-mono text-[10px] font-semibold tracking-wider text-indigo-600 uppercase">
              02 · Proof-First Policy Verification
            </span>
            <h1 className="font-display truncate text-base font-extrabold text-[#14192e] sm:text-lg">
              AI Policy Assistant
            </h1>
          </div>
          <div className="flex items-center gap-2">
            {selectedPolicy && (
              <button
                type="button"
                onClick={handleResetChat}
                className="inline-flex items-center gap-1 rounded-full border border-indigo-200 bg-white px-3 py-1 text-[11px] font-semibold text-[#334168] transition-colors hover:border-indigo-400 hover:text-[#14192e]"
              >
                <RotateCcw className="h-3 w-3" aria-hidden="true" />
                <span>New Request</span>
              </button>
            )}
            {onOpenSettings ? (
              <button
                type="button"
                onClick={onOpenSettings}
                className="inline-flex items-center gap-1 rounded-full bg-[#14192e] px-3.5 py-1 text-[11px] font-semibold text-white transition-colors hover:bg-indigo-700"
              >
                <span>Policies</span>
              </button>
            ) : (
              <Link
                href="/settings"
                className="inline-flex items-center gap-1 rounded-full bg-[#14192e] px-3.5 py-1 text-[11px] font-semibold text-white transition-colors hover:bg-indigo-700"
              >
                <span>Policies</span>
              </Link>
            )}
          </div>
        </div>

        {/* Conversation Viewport */}
        <div
          className={`space-y-5 p-4 sm:p-6 ${
            stageMode ? "stage-scroll min-h-0 flex-1 overflow-y-auto" : ""
          }`}
        >
          {/* AI Greeting Turn */}
          <div className="flex items-start gap-3">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-indigo-600 to-sky-500 text-white shadow-sm">
              <Bot className="h-4 w-4" aria-hidden="true" />
            </span>
            <div className="min-w-0 flex-1 space-y-3">
              <div className="pearl-card inline-block rounded-2xl rounded-tl-sm border border-indigo-100 px-4 py-3 text-sm text-[#14192e]">
                <p className="font-bold">How can I assist you today?</p>
                <p className="mt-0.5 text-xs text-[#525f82]">
                  Choose a policy category below. Every request is verified for
                  document authenticity, arithmetic accuracy, and policy
                  compliance before a verdict is issued.
                </p>
              </div>

              {/* Dynamic Topic Option Pills */}
              <div
                role="group"
                aria-label="Choose assistance topic"
                className="flex flex-wrap gap-2"
              >
                {policies.map((policy) => {
                  const isSelected = selectedPolicyId === policy.id;
                  return (
                    <button
                      key={policy.id}
                      type="button"
                      onClick={() => handleSelectTopic(policy)}
                      aria-pressed={isSelected}
                      className={`inline-flex items-center gap-1.5 rounded-full border px-3.5 py-1.5 text-xs font-semibold transition-all duration-200 hover:-translate-y-0.5 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-500 ${
                        isSelected
                          ? "border-[#14192e] bg-[#14192e] text-white shadow-sm"
                          : "border-indigo-200/80 bg-white text-[#25304d] hover:border-indigo-400 hover:bg-indigo-50/70"
                      }`}
                    >
                      <span>{policy.topicLabel}</span>
                      {(policy.isCustom || policy.modifiedLocally) && (
                        <span
                          className={`rounded-full px-1.5 py-0.5 font-mono text-[9px] uppercase ${
                            isSelected
                              ? "bg-white/20 text-white"
                              : "bg-indigo-100 text-indigo-700"
                          }`}
                        >
                          Custom
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Selected Option + Dynamic Follow-Up Prompt */}
          {selectedPolicy && (
            <>
              <div className="animate-card-pop flex items-start justify-end gap-3">
                <div className="rounded-2xl rounded-tr-sm bg-[#14192e] px-4 py-2 text-sm font-semibold text-white shadow-xs">
                  {selectedPolicy.topicLabel}
                </div>
                <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border border-indigo-200 bg-white text-[#14192e]">
                  <User className="h-4 w-4" aria-hidden="true" />
                </span>
              </div>

              <div className="animate-card-pop flex items-start gap-3">
                <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-indigo-600 to-sky-500 text-white shadow-sm">
                  <Bot className="h-4 w-4" aria-hidden="true" />
                </span>
                <div className="min-w-0 flex-1 space-y-2">
                  <div className="pearl-card rounded-2xl rounded-tl-sm border border-indigo-100 px-4 py-3 text-sm leading-relaxed text-[#1e2640]">
                    <p>
                      How can I assist you regarding your{" "}
                      <span className="font-bold text-indigo-700">
                        {selectedPolicy.topicLabel}
                      </span>
                      ? Please tell me your issue and attach proof such as a{" "}
                      <span className="font-semibold text-[#14192e]">
                        bill, written order, or invoice
                      </span>{" "}
                      (PDF, PNG, or JPEG).
                    </p>
                  </div>

                  {/* Active Policy & Verification Pills */}
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-800">
                      <ScanSearch className="h-3 w-3" aria-hidden="true" />
                      Forensic Proof Check Active
                    </span>
                    <span className="inline-flex items-center gap-1 rounded-full border border-indigo-200/80 bg-white px-2.5 py-0.5 font-mono text-[10px] text-[#334168]">
                      <ShieldCheck
                        className="h-3 w-3 text-indigo-600"
                        aria-hidden="true"
                      />
                      {selectedPolicy.id} (v{selectedPolicy.version})
                    </span>
                    {(selectedPolicy.isCustom || selectedPolicy.modifiedLocally) && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-violet-200 bg-violet-50 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-violet-700">
                        <Sparkles className="h-3 w-3" aria-hidden="true" />
                        Custom Rule Active
                      </span>
                    )}
                  </div>
                </div>
              </div>
            </>
          )}

          {/* Evaluated Conversation Turns */}
          {turns.map((turn) => (
            <div
              key={turn.id}
              className="space-y-4 border-t border-indigo-950/6 pt-4"
            >
              {/* User Turn */}
              <div className="flex items-start justify-end gap-3">
                <div className="max-w-2xl space-y-2 rounded-2xl rounded-tr-sm bg-[#14192e] px-4 py-3 text-sm text-white shadow-xs">
                  <p className="whitespace-pre-wrap leading-relaxed">
                    {turn.userMessage}
                  </p>
                  {(turn.attachedFilenames.length > 0 ||
                    turn.mergedPriorProofCount > 0) && (
                    <div className="flex flex-wrap gap-1.5 border-t border-white/15 pt-2">
                      {turn.mergedPriorProofCount > 0 && (
                        <span className="inline-flex items-center gap-1 rounded-full bg-indigo-500/35 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-indigo-100">
                          <History className="h-3 w-3" aria-hidden="true" />
                          <span>
                            +{turn.mergedPriorProofCount} Prior Proof Merged
                          </span>
                        </span>
                      )}
                      {turn.attachedFilenames.map((name, idx) => (
                        <span
                          key={`${name}-${idx}`}
                          className="inline-flex items-center gap-1 rounded-full bg-white/15 px-2.5 py-0.5 font-mono text-[10px] text-slate-100"
                        >
                          <Paperclip className="h-3 w-3" aria-hidden="true" />
                          <span>{name}</span>
                        </span>
                      ))}
                    </div>
                  )}
                </div>
                <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border border-indigo-200 bg-white text-[#14192e]">
                  <User className="h-4 w-4" aria-hidden="true" />
                </span>
              </div>

              {/* AI Final Verdict Turn */}
              <div className="flex items-start gap-3">
                <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-indigo-600 to-sky-500 text-white shadow-sm">
                  <Bot className="h-4 w-4" aria-hidden="true" />
                </span>
                <div className="min-w-0 flex-1 space-y-3">
                  {turn.error ? (
                    <div
                      role="alert"
                      className="rounded-2xl border border-rose-200 bg-rose-50 p-4 text-xs text-rose-900"
                    >
                      <div className="flex items-start gap-2">
                        <AlertOctagon
                          className="mt-0.5 h-4 w-4 shrink-0 text-rose-600"
                          aria-hidden="true"
                        />
                        <div>
                          <p className="font-semibold">{turn.error.title}</p>
                          <p className="mt-1 leading-relaxed">
                            {turn.error.message}
                          </p>
                        </div>
                      </div>
                    </div>
                  ) : turn.result ? (
                    <div className="space-y-3">
                      {turn.result.proofAnalyses.length > 0 && (
                        <div className="space-y-2.5">
                          {turn.result.proofAnalyses.map((analysis) => (
                            <ProofForensicsCard
                              key={analysis.proof_id}
                              analysis={analysis}
                            />
                          ))}
                        </div>
                      )}

                      {/* Primary Verdict Card */}
                      <div className="animate-card-pop pearl-card rounded-2xl border border-indigo-200/80 p-5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <DecisionBadge
                            decision={turn.result.data.decision}
                            size="lg"
                          />
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="rounded-full border border-indigo-200 bg-indigo-50/70 px-3 py-1 font-mono text-[11px] font-semibold text-[#14192e]">
                              {turn.result.data.reason_code}
                            </span>
                            {turn.result.decisionTrace?.stage_timings_ms && (
                              <span className="inline-flex items-center gap-1 rounded-full border border-slate-200 bg-white px-2.5 py-1 font-mono text-[10px] text-[#5c6788]">
                                <Clock className="h-3 w-3" aria-hidden="true" />
                                {
                                  turn.result.decisionTrace.stage_timings_ms
                                    .total_ms
                                }
                                ms
                              </span>
                            )}
                          </div>
                        </div>

                        <p className="mt-3 text-sm leading-relaxed text-[#1e2640]">
                          {turn.result.data.explanation}
                        </p>

                        {/* Clear plain-English rationale box for escalate & request_info */}
                        {(() => {
                          const rationale = getDecisionRationale(
                            turn.result.data,
                            turn.result.decisionTrace?.recommended_next_action
                          );
                          if (!rationale) return null;
                          const isEscalate =
                            turn.result.data.decision === "escalate";
                          return (
                            <div
                              className={`mt-3 rounded-xl border px-3.5 py-3 text-xs ${
                                isEscalate
                                  ? "border-indigo-200 bg-indigo-50/75 text-indigo-950"
                                  : "border-amber-200 bg-amber-50/75 text-amber-950"
                              }`}
                            >
                              <div className="flex items-center gap-2">
                                {isEscalate ? (
                                  <ShieldAlert
                                    className="h-4 w-4 shrink-0 text-indigo-600"
                                    aria-hidden="true"
                                  />
                                ) : (
                                  <HelpCircle
                                    className="h-4 w-4 shrink-0 text-amber-600"
                                    aria-hidden="true"
                                  />
                                )}
                                <p className="font-mono text-[10px] font-bold tracking-wider uppercase">
                                  {rationale.heading}
                                </p>
                              </div>
                              <p className="mt-1.5 leading-relaxed opacity-90">
                                {rationale.why}
                              </p>
                              <p className="mt-1.5 border-t border-current/10 pt-1.5 text-[11px] font-medium">
                                <span className="font-mono text-[10px] font-bold uppercase opacity-75">
                                  Next Step:{" "}
                                </span>
                                {rationale.nextStep}
                              </p>
                            </div>
                          );
                        })()}

                        {turn.result.data.key_inconsistency_or_gap &&
                          (() => {
                            const gapText =
                              turn.result.data.key_inconsistency_or_gap.trim();
                            const isNoGap = /^none\b/i.test(gapText);
                            return (
                              <div
                                className={`mt-3 flex items-start gap-2 rounded-xl border px-3 py-2 text-xs ${
                                  isNoGap
                                    ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                                    : "border-amber-200 bg-amber-50 text-amber-900"
                                }`}
                              >
                                {isNoGap ? (
                                  <CheckCircle2
                                    className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600"
                                    aria-hidden="true"
                                  />
                                ) : (
                                  <AlertTriangle
                                    className="mt-0.5 h-4 w-4 shrink-0 text-amber-600"
                                    aria-hidden="true"
                                  />
                                )}
                                <span>{gapText}</span>
                              </div>
                            );
                          })()}

                        {/* Tracked Fact Provenance: Verified Facts vs. Unverified Requester Claims */}
                        {turn.result.data.tracked_facts.length > 0 && (
                          <div className="mt-3.5 rounded-xl border border-indigo-100 bg-indigo-50/35 p-3">
                            <p className="mb-2 font-mono text-[10px] font-semibold tracking-wider text-indigo-700 uppercase">
                              Fact Provenance (Verified vs. Requester Claims)
                            </p>
                            <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                              {turn.result.data.tracked_facts.map(
                                (fact, idx) => (
                                  <div
                                    key={`${fact.field}-${fact.source_id}-${idx}`}
                                    className="flex items-center justify-between gap-2 rounded-lg border border-white bg-white/90 px-2.5 py-1.5 text-[11px]"
                                  >
                                    <div className="min-w-0">
                                      <span className="font-mono font-semibold text-[#14192e]">
                                        {fact.field}
                                      </span>
                                      <span className="mx-1 text-slate-400">
                                        =
                                      </span>
                                      <span className="font-mono text-[#374263]">
                                        {String(fact.value)}
                                      </span>
                                    </div>
                                    <span
                                      className={`shrink-0 rounded-full px-2 py-0.5 font-mono text-[9px] font-semibold uppercase ${
                                        fact.verified
                                          ? "bg-emerald-50 text-emerald-700"
                                          : "bg-amber-50 text-amber-800"
                                      }`}
                                    >
                                      {fact.verified
                                        ? fact.source_id
                                        : "Unverified Claim"}
                                    </span>
                                  </div>
                                )
                              )}
                            </div>
                          </div>
                        )}

                        {turn.result.data.missing_fields.length > 0 && (
                          <div className="mt-3 flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-[10px] font-semibold tracking-wider text-slate-500 uppercase">
                              Missing Required Info:
                            </span>
                            {turn.result.data.missing_fields.map((f) => (
                              <span
                                key={f}
                                className="rounded-full border border-amber-200 bg-amber-50 px-2.5 py-0.5 font-mono text-[11px] font-medium text-amber-900"
                              >
                                {f}
                              </span>
                            ))}
                          </div>
                        )}

                        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-[10px] font-semibold tracking-wider text-slate-500 uppercase">
                              Verified Evidence:
                            </span>
                            {turn.result.data.evidence_ids.length > 0 ? (
                              turn.result.data.evidence_ids.map((id) => (
                                <span
                                  key={id}
                                  className="rounded-full border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-indigo-800"
                                >
                                  {id}
                                </span>
                              ))
                            ) : (
                              <span className="text-xs text-slate-400">None</span>
                            )}
                          </div>

                          {turn.result.data.persuasion_flags.length > 0 && (
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-mono text-[10px] text-slate-500 uppercase">
                                Audit Flags:
                              </span>
                              {turn.result.data.persuasion_flags.map((flag) => (
                                <FlagChip key={flag} flag={flag} />
                              ))}
                            </div>
                          )}
                        </div>
                      </div>

                      {/* Rule-Check Timeline */}
                      {turn.result.decisionTrace && (
                        <div className="pearl-card rounded-2xl border border-indigo-100 p-4">
                          <div className="mb-2 flex items-center justify-between gap-2">
                            <h3 className="font-mono text-[10px] font-semibold tracking-wider text-indigo-700 uppercase">
                              Policy Verification Steps ({turn.policyUsed.id})
                            </h3>
                            <span className="font-mono text-[10px] text-slate-400">
                              {turn.result.decisionTrace.policy_family}
                            </span>
                          </div>
                          <ol className="space-y-1.5">
                            {turn.result.decisionTrace.rule_checks.map(
                              (chk, i) => (
                                <li
                                  key={`${chk.step}-${i}`}
                                  className="flex items-start gap-2 rounded-lg bg-slate-50/90 px-3 py-2 text-xs"
                                >
                                  {chk.status === "passed" ? (
                                    <CheckCircle2
                                      className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600"
                                      aria-hidden="true"
                                    />
                                  ) : chk.status === "blocked" ? (
                                    <AlertTriangle
                                      className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600"
                                      aria-hidden="true"
                                    />
                                  ) : (
                                    <XCircle
                                      className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-600"
                                      aria-hidden="true"
                                    />
                                  )}
                                  <span>
                                    <strong className="text-[#14192e]">
                                      {chk.step}:{" "}
                                    </strong>
                                    <span className="text-[#4a5578]">
                                      {chk.detail}
                                    </span>
                                  </span>
                                </li>
                              )
                            )}
                          </ol>
                        </div>
                      )}

                      {/* Side-by-Side Cross-Check (when backend records are supplied via API) */}
                      {turn.result.decisionTrace?.receipt_cross_check &&
                        turn.result.decisionTrace.receipt_cross_check.checks
                          .length > 0 && (
                          <div className="pearl-card rounded-2xl border border-indigo-100 p-4">
                            <div className="mb-2 flex items-center justify-between gap-2">
                              <h3 className="font-mono text-[10px] font-semibold tracking-wider text-indigo-700 uppercase">
                                Receipt Cross-Check (Policy, Claim &amp; Records)
                              </h3>
                              <StatusPill
                                label={
                                  turn.result.decisionTrace.receipt_cross_check
                                    .has_mismatch
                                    ? "Mismatch Found"
                                    : "Matched"
                                }
                                tone={
                                  turn.result.decisionTrace.receipt_cross_check
                                    .has_mismatch
                                    ? "rose"
                                    : "emerald"
                                }
                              />
                            </div>
                            <div className="overflow-x-auto">
                              <table className="w-full border-collapse text-left text-xs">
                                <thead>
                                  <tr className="border-b border-slate-200 text-[10px] uppercase text-slate-400">
                                    <th className="py-1.5 pr-3">Field</th>
                                    <th className="py-1.5 pr-3">
                                      Uploaded Proof
                                    </th>
                                    <th className="py-1.5 pr-3">Record</th>
                                    <th className="py-1.5">Status</th>
                                  </tr>
                                </thead>
                                <tbody className="divide-y divide-slate-100">
                                  {turn.result.decisionTrace.receipt_cross_check.checks.map(
                                    (c, idx) => (
                                      <tr key={`${c.field}-${idx}`}>
                                        <td className="py-2 pr-3 font-medium text-[#14192e]">
                                          {c.field}
                                        </td>
                                        <td className="py-2 pr-3 font-mono text-[#374263]">
                                          {c.proof_value}
                                        </td>
                                        <td className="py-2 pr-3 font-mono text-[#374263]">
                                          {c.record_value}
                                        </td>
                                        <td className="py-2">
                                          <StatusPill
                                            label={
                                              c.status === "match"
                                                ? "Match"
                                                : "Mismatch"
                                            }
                                            tone={
                                              c.status === "match"
                                                ? "emerald"
                                                : "rose"
                                            }
                                          />
                                        </td>
                                      </tr>
                                    )
                                  )}
                                </tbody>
                              </table>
                            </div>
                          </div>
                        )}

                      {/* Simulated Action Safety Receipt */}
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-indigo-200/80 bg-[#14192e] px-4 py-2.5 text-xs text-slate-200">
                        <div className="flex items-center gap-2">
                          <TerminalSquare
                            className="h-4 w-4 text-sky-300"
                            aria-hidden="true"
                          />
                          <span>
                            <strong className="font-mono text-white">
                              {turn.result.data.simulated_action.action_type}
                            </strong>{" "}
                            — {turn.result.data.simulated_action.description}
                          </span>
                        </div>
                        <span className="rounded-full border border-sky-300/35 bg-white/10 px-2.5 py-0.5 font-mono text-[10px] font-semibold tracking-wider text-sky-200 uppercase">
                          SIMULATED · NOT EXECUTED
                        </span>
                      </div>
                    </div>
                  ) : null}
                </div>
              </div>
            </div>
          ))}

          {/* Honest Processing Indicator */}
          {isEvaluating && (
            <div
              role="status"
              aria-live="polite"
              className="flex items-start gap-3 border-t border-indigo-950/6 pt-4"
            >
              <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-indigo-600 to-sky-500 text-white">
                <Bot className="h-4 w-4 animate-pulse" aria-hidden="true" />
              </span>
              <div className="pearl-card flex-1 rounded-2xl rounded-tl-sm border border-indigo-200 px-4 py-3 text-xs text-[#1e2640]">
                <p className="font-bold text-indigo-700">
                  Verifying document &amp; facts against {selectedPolicy?.id}...
                </p>
                <p className="mt-1 text-[#525f82]">
                  Running pixel/metadata forensics, Word/PDF origin checks,
                  receipt arithmetic verification, and deterministic policy rules.
                </p>
              </div>
            </div>
          )}

          <div ref={bottomAnchorRef} />
        </div>

        {/* Docked Bottom Composer */}
        <div className="shrink-0 border-t border-indigo-950/6 bg-white/75 p-3.5 sm:p-4">
          {!selectedPolicy ? (
            <p className="text-center text-xs text-[#5c6788]">
              Select one of the assistance options above to describe your issue
              and attach proof (bill, written order, or invoice).
            </p>
          ) : (
            <form
              onSubmit={(e) => void handleSubmitIssue(e)}
              className="space-y-2.5"
            >
              {retainedProofs.length > 0 && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-indigo-200 bg-indigo-50/75 px-3 py-1.5 text-[11px] text-indigo-950">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <History
                      className="h-3.5 w-3.5 shrink-0 text-indigo-600"
                      aria-hidden="true"
                    />
                    <span className="font-semibold">Thread Proof Memory:</span>
                    <span>
                      Keeping {retainedProofs.length} prior file(s) (
                      {retainedProofs
                        .map((p) => p.attachment.filename)
                        .join(", ")}
                      )
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setRetainedProofs([])}
                    className="rounded-full border border-indigo-300 bg-white px-2.5 py-0.5 font-mono text-[10px] font-semibold text-indigo-700 hover:border-rose-400 hover:text-rose-700"
                  >
                    Clear
                  </button>
                </div>
              )}

              {proofs.length > 0 ? (
                <div className="flex flex-wrap gap-2">
                  {proofs.map(({ attachment, previewUrl }) => {
                    const isPdf = attachment.mime_type === "application/pdf";
                    return (
                      <div
                        key={attachment.id}
                        className="flex items-center gap-2 rounded-xl border border-indigo-200 bg-white px-2.5 py-1 text-xs text-[#14192e] shadow-2xs"
                      >
                        {isPdf ? (
                          <FileText
                            className="h-4 w-4 text-indigo-600"
                            aria-hidden="true"
                          />
                        ) : (
                          // eslint-disable-next-line @next/next/no-img-element
                          <img
                            src={previewUrl}
                            alt={attachment.filename}
                            className="h-6 w-6 rounded object-cover"
                          />
                        )}
                        <span className="max-w-[160px] truncate font-medium">
                          {attachment.filename}
                        </span>
                        <span className="font-mono text-[10px] text-emerald-700">
                          Ready
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            setProofs((prev) =>
                              prev.filter(
                                (item) => item.attachment.id !== attachment.id
                              )
                            )
                          }
                          aria-label={`Remove ${attachment.filename}`}
                          className="rounded-full p-0.5 text-slate-400 hover:bg-slate-100 hover:text-slate-900"
                        >
                          <X className="h-3.5 w-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    );
                  })}
                </div>
              ) : retainedProofs.length === 0 ? (
                <div className="flex items-center gap-2 rounded-xl border border-indigo-200/80 bg-indigo-50/60 px-3 py-1.5 text-[11px] text-[#2b3759]">
                  <ScanSearch
                    className="h-3.5 w-3.5 shrink-0 text-indigo-600"
                    aria-hidden="true"
                  />
                  <span>
                    <strong>Proof Required:</strong> Attach your bill, written
                    order, or invoice (PDF, PNG, or JPEG) for verification.
                  </span>
                </div>
              ) : null}

              {uploadError && (
                <div
                  role="alert"
                  className="flex items-center gap-1.5 rounded-xl border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800"
                >
                  <AlertCircle
                    className="h-3.5 w-3.5 shrink-0 text-rose-600"
                    aria-hidden="true"
                  />
                  <span>{uploadError}</span>
                </div>
              )}

              <div className="rounded-2xl border border-indigo-200/80 bg-white p-2 focus-within:border-indigo-500 focus-within:ring-2 focus-within:ring-indigo-500/15">
                <label htmlFor="assistant-issue-input" className="sr-only">
                  Describe your issue regarding {selectedPolicy.topicLabel}
                </label>
                <textarea
                  id="assistant-issue-input"
                  rows={2}
                  disabled={isEvaluating}
                  value={messageInput}
                  onChange={(e) => setMessageInput(e.target.value)}
                  placeholder={
                    retainedProofs.length > 0
                      ? "Add follow-up details or attach an additional proof photo/PDF..."
                      : `Describe your ${selectedPolicy.topicLabel.toLowerCase()} issue and attach proof (PDF, PNG, JPEG)...`
                  }
                  className="w-full resize-none bg-transparent px-2 py-1 text-sm text-[#14192e] placeholder:text-slate-400 focus:outline-none disabled:opacity-60"
                />

                <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      ref={fileInputRef}
                      id="assistant-proof-upload"
                      type="file"
                      multiple
                      accept="application/pdf,image/png,image/jpeg"
                      disabled={isEvaluating || availableUploadSlots <= 0}
                      onChange={(e) => void handleFilesSelected(e.target.files)}
                      className="sr-only"
                    />
                    <label
                      htmlFor="assistant-proof-upload"
                      className={`inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-indigo-200 bg-indigo-50/75 px-3 py-1.5 text-xs font-semibold text-indigo-800 transition-colors hover:border-indigo-400 hover:bg-indigo-100/80 ${
                        isEvaluating || availableUploadSlots <= 0
                          ? "pointer-events-none opacity-50"
                          : ""
                      }`}
                    >
                      <Paperclip className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>
                        Attach Proof ({totalProofsReady}/{MAX_FILES})
                      </span>
                    </label>
                  </div>

                  <button
                    type="submit"
                    disabled={
                      isEvaluating ||
                      !messageInput.trim() ||
                      totalProofsReady === 0
                    }
                    className="inline-flex items-center gap-2 rounded-full bg-[#14192e] px-5 py-1.5 text-xs font-bold tracking-wide text-white shadow-xs transition-all hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <span>
                      {isEvaluating ? "Verifying..." : "Verify & Get Verdict"}
                    </span>
                    <SendHorizontal
                      className="h-3.5 w-3.5"
                      aria-hidden="true"
                    />
                  </button>
                </div>
              </div>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
