import { readFile } from "node:fs/promises";
import path from "node:path";
import Link from "next/link";
import { ArrowLeft, ShieldCheck } from "lucide-react";

async function loadPromptsMarkdown(): Promise<string> {
  "use cache";
  try {
    return await readFile(path.join(process.cwd(), "prompt.md"), "utf-8");
  } catch {
    return "prompt.md is not available in this environment.";
  }
}

export default async function PromptsPage() {
  const content = await loadPromptsMarkdown();

  return (
    <div className="min-h-screen bg-gradient-to-br from-[#e8f0ff] via-[#f2f4ff] to-[#f7edff] text-[#14192e]">
      <header className="border-b border-indigo-950/8 bg-white/80">
        <div className="mx-auto flex max-w-5xl items-center justify-between gap-3 px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-2.5">
            <span className="flex h-8 w-8 items-center justify-center rounded-xl bg-gradient-to-br from-indigo-600 to-sky-500 text-white">
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            </span>
            <span className="font-display text-sm font-extrabold tracking-tight text-[#14192e] uppercase">
              VeriShield · prompt.md
            </span>
          </div>
          <Link
            href="/"
            className="inline-flex items-center gap-1.5 rounded-full bg-[#14192e] px-4 py-1.5 text-xs font-bold tracking-wider text-white uppercase transition-colors hover:bg-indigo-700"
          >
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Back to Stage</span>
          </Link>
        </div>
      </header>

      <main className="mx-auto max-w-5xl px-4 py-8 sm:px-6">
        <article className="pearl-stage-panel rounded-3xl border border-white p-6">
          <pre className="whitespace-pre-wrap font-mono text-xs leading-relaxed text-[#1e2640]">
            {content}
          </pre>
        </article>
      </main>
    </div>
  );
}
