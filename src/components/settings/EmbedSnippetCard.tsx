"use client";

import { useState, useSyncExternalStore } from "react";
import Link from "next/link";
import {
  Check,
  Code2,
  Copy,
  ExternalLink,
  Globe,
  Webhook,
} from "lucide-react";
import type { ManagedPolicy } from "@/lib/client/policyStore";

type IntegrationTab = "widget" | "iframe" | "webhook";

export interface EmbedSnippetCardProps {
  policy: ManagedPolicy | null;
}

const DEFAULT_BASE_URL = "https://verishield-zeta.vercel.app";

const emptySubscribe = () => () => {};

export function EmbedSnippetCard({ policy }: EmbedSnippetCardProps) {
  const [tab, setTab] = useState<IntegrationTab>("widget");
  const origin = useSyncExternalStore(
    emptySubscribe,
    () => window.location.origin || DEFAULT_BASE_URL,
    () => DEFAULT_BASE_URL
  );
  const [copied, setCopied] = useState(false);

  const policyId = policy?.id ?? "NSR-POL-REFUND-14D";
  const topicLabel = policy?.topicLabel ?? "Refund";
  const safePolicyContent = (policy?.content ?? "Standard 14-day refund policy.")
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\r?\n/g, " ")
    .slice(0, 180);

  const widgetSnippet = `<!-- VeriShield Drop-In B2B Policy Verifier (${topicLabel}) -->
<script src="${origin}/embed.js"
  data-policy="${policyId}"
  data-label="Verify ${topicLabel} Claim"
  data-accent="#6366f1" defer></script>`;

  const iframeSnippet = `<iframe
  src="${origin}/embed?topic=${encodeURIComponent(policyId)}"
  title="VeriShield ${topicLabel} Policy Verifier"
  style="width:100%;height:760px;border:0;border-radius:20px;overflow:hidden;"
  loading="lazy"></iframe>`;

  const webhookSnippet = `curl -X POST "${origin}/api/evaluate" \\
  -H "Content-Type: application/json" \\
  -d '{
    "case_id": "SHOP-ORDER-9042",
    "policy_packet": {
      "id": "${policyId}",
      "content": "${safePolicyContent}...",
      "availability": "available"
    },
    "transaction_records": [],
    "customer_message": "Attached my bill for ${topicLabel.toLowerCase()} review.",
    "proof_attachment": {
      "id": "PROOF-IMG-01",
      "filename": "invoice.png",
      "mime_type": "image/png",
      "base64_data": "<BASE64_RECEIPT_OR_PDF>"
    }
  }'`;

  const activeCode =
    tab === "widget"
      ? widgetSnippet
      : tab === "iframe"
        ? iframeSnippet
        : webhookSnippet;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeCode);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  return (
    <section
      aria-label="Drop-In B2B Embed and Webhook Integration"
      className="pearl-card rounded-2xl border border-indigo-200/80 p-5 sm:p-6"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-indigo-100 pb-4">
        <div>
          <span className="font-mono text-[10px] font-bold tracking-[0.16em] text-indigo-600 uppercase">
            2-Minute B2B Deployment · Shopify · Zendesk · Custom App
          </span>
          <h2 className="font-display mt-1 text-lg font-extrabold tracking-wide text-[#14192e] uppercase">
            Drop-In Embed &amp; Webhook Snippet
          </h2>
          <p className="mt-0.5 text-xs text-[#525f82]">
            Pre-configured for active policy{" "}
            <code className="rounded bg-indigo-50 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-indigo-700">
              {policyId}
            </code>{" "}
            ({topicLabel}). Paste into any website or backend workflow—zero
            stack migration needed.
          </p>
        </div>

        <Link
          href={`/embed?topic=${encodeURIComponent(policyId)}`}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1.5 rounded-full border border-indigo-200 bg-indigo-50 px-3.5 py-1.5 text-xs font-bold tracking-wider text-indigo-700 uppercase transition-colors hover:border-indigo-400 hover:bg-indigo-100"
        >
          <span>Open Live Widget</span>
          <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
        </Link>
      </div>

      {/* Mode Switcher Tabs + Copy Button */}
      <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
        <div
          role="tablist"
          aria-label="Integration snippet format"
          className="inline-flex flex-wrap items-center gap-1 rounded-full border border-indigo-200/80 bg-indigo-50/50 p-1"
        >
          <button
            type="button"
            role="tab"
            aria-selected={tab === "widget"}
            onClick={() => {
              setTab("widget");
              setCopied(false);
            }}
            className={`inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-bold transition-colors ${
              tab === "widget"
                ? "bg-[#14192e] text-white"
                : "text-[#4a5578] hover:text-[#14192e]"
            }`}
          >
            <Globe className="h-3.5 w-3.5" aria-hidden="true" />
            <span>3-Line Widget</span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={tab === "iframe"}
            onClick={() => {
              setTab("iframe");
              setCopied(false);
            }}
            className={`inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-bold transition-colors ${
              tab === "iframe"
                ? "bg-[#14192e] text-white"
                : "text-[#4a5578] hover:text-[#14192e]"
            }`}
          >
            <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Inline iFrame</span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={tab === "webhook"}
            onClick={() => {
              setTab("webhook");
              setCopied(false);
            }}
            className={`inline-flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-bold transition-colors ${
              tab === "webhook"
                ? "bg-[#14192e] text-white"
                : "text-[#4a5578] hover:text-[#14192e]"
            }`}
          >
            <Webhook className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Webhook / REST API</span>
          </button>
        </div>

        <button
          type="button"
          onClick={() => void handleCopy()}
          className="inline-flex items-center gap-1.5 rounded-full bg-[#14192e] px-4 py-1.5 text-xs font-extrabold tracking-wider text-white uppercase transition-colors hover:bg-indigo-700"
        >
          {copied ? (
            <>
              <Check className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Copied!</span>
            </>
          ) : (
            <>
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Copy Snippet</span>
            </>
          )}
        </button>
      </div>

      {/* Code Display */}
      <pre className="mt-3.5 overflow-x-auto rounded-2xl border border-indigo-200/70 bg-[#14192e] p-4 font-mono text-xs leading-relaxed text-indigo-100">
        <code>{activeCode}</code>
      </pre>

      <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#525f82]">
        <span>
          {tab === "widget"
            ? "Mounts a floating launcher button on any site that opens the proof-first verifier modal."
            : tab === "iframe"
              ? "Drop directly inside your Returns Portal, Help Center, or HR Self-Service page."
              : "Returns strict JSON with decision, reason_code, evidence_ids, proof forensics, and simulated_action.executed = false."}
        </span>
        <span className="font-mono text-[10px] font-semibold text-indigo-700">
          Endpoint: POST /api/evaluate
        </span>
      </div>
    </section>
  );
}
