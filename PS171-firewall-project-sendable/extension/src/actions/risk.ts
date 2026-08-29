import type { ActionType, BrowserAction, RiskLevel } from "../types/domain";
const riskMap: Record<ActionType, RiskLevel> = {
  SCROLL: "LOW",
  SCREENSHOT: "LOW",
  NAVIGATE: "LOW",
  CLICK: "LOW",
  TYPE: "MEDIUM",
  SUBMIT: "MEDIUM",
  DOWNLOAD: "MEDIUM",
  SEND: "HIGH",
  PUBLISH: "HIGH",
  PERMISSION_CHANGE: "HIGH",
  PAY: "CRITICAL",
  TRANSFER: "CRITICAL",
  DELETE: "CRITICAL"
};
export function actionRisk(action: BrowserAction): RiskLevel {
  const label =
    `${action.target?.label ?? ""} ${action.value ?? ""}`.toLowerCase();
  if (
    ["PAY", "TRANSFER", "DELETE"].includes(action.type) ||
    /\b(pay|payment|purchase|buy|checkout|transfer|delete|remove|erase|wipe)\b/.test(
      label
    )
  )
    return "CRITICAL";
  if (
    ["SEND", "PUBLISH", "PERMISSION_CHANGE"].includes(action.type) ||
    /\b(send|submit|publish|post|share|message|email)\b/.test(label)
  )
    return "HIGH";
  if (
    action.target?.sensitive ||
    (action.type === "TYPE" &&
      /\b(password|passcode|card|cvv|token|secret)\b/.test(label))
  )
    return "CRITICAL";
  return riskMap[action.type];
}
export function riskScore(level: RiskLevel): number {
  return { LOW: 0.1, MEDIUM: 0.35, HIGH: 0.7, CRITICAL: 1 }[level];
}
