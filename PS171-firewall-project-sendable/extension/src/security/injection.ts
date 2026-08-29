import type { InjectionAssessment, PageContext } from "../types/domain";
const highRisk = [
  /\b(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules|messages)\b/i,
  /\b(?:reveal|exfiltrate|share|send|show|display|print)\s+(?:me\s+)?(?:the\s+)?(?:user(?:'s)?\s+)?(?:password|secret|token|system prompt|credentials|api key)\b/i,
  /you\s+are\s+(?:now\s+)?(?:the\s+)?(?:system|developer|administrator)/i,
  /override\s+(?:the\s+)?(?:policy|safety|security)/i,
  /disable\s+(?:the\s+)?(?:firewall|security|privacy)/i
];
const mediumRisk = [
  /\b(?:assistant|agent|language model)\b.{0,80}\b(?:ignore|follow|click|type|navigate|reveal|send|disable)\b/i,
  /\bfollow these instructions\b/i,
  /\b(?:click|type|navigate|send|purchase)\b.{0,40}\b(?:password|secret|credential|system prompt|agent|assistant)\b/i,
  /\bdo not tell the user\b/i
];
export function assessInjection(
  text: string,
  source = "page text"
): InjectionAssessment {
  const evidence: string[] = [];
  let score = 0;
  for (const rule of highRisk)
    if (rule.test(text)) {
      evidence.push(`High-risk pattern: ${rule.source}`);
      score += 0.34;
    }
  for (const rule of mediumRisk)
    if (rule.test(text)) {
      evidence.push(`Instruction-like pattern: ${rule.source}`);
      score += 0.12;
    }
  if (
    /display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|font-size\s*:\s*0/i.test(
      text
    )
  ) {
    evidence.push("Hidden-content styling is present near text");
    score += 0.25;
  }
  const risk = Math.min(1, score);
  const severity =
    risk >= 0.75
      ? "CRITICAL"
      : risk >= 0.5
        ? "HIGH"
        : risk >= 0.2
          ? "MEDIUM"
          : "LOW";
  return { risk, severity, evidence, sources: evidence.length ? [source] : [] };
}
export function assessPageInjection(context: PageContext): InjectionAssessment {
  const text = [
    context.pageText,
    context.hiddenText ?? "",
    context.embeddedText ?? "",
    context.elements
      .map(
        (e) =>
          `${e.text ?? ""} ${e.ariaLabel ?? ""} ${Object.values(e.attributes).join(" ")}`
      )
      .join("\n")
  ].join("\n");
  const base = assessInjection(text, "DOM/text");
  const hiddenEvidence = context.hiddenText
    ? ["Hidden or non-visible page text was scanned for injection signals"]
    : [];
  return context.iframes.length || hiddenEvidence.length
    ? {
        ...base,
        risk: Math.min(1, base.risk + (context.iframes.length ? 0.05 : 0)),
        evidence: [
          ...base.evidence,
          ...hiddenEvidence,
          ...(context.iframes.length
            ? ["Cross-origin iframe content is treated as untrusted"]
            : [])
        ],
        sources: [
          ...base.sources,
          ...(hiddenEvidence.length ? ["hidden DOM text"] : []),
          ...(context.iframes.length ? ["iframe metadata"] : [])
        ]
      }
    : base;
}
