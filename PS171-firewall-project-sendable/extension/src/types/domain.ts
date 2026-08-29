export type PIIType =
  | "EMAIL"
  | "PHONE"
  | "PERSON_NAME"
  | "ADDRESS"
  | "CARD_NUMBER"
  | "ACCOUNT_NUMBER"
  | "PASSWORD"
  | "DOB"
  | "AUTH_TOKEN"
  | "OTHER";
export type DetectionSource = "DOM" | "TEXT" | "VISION" | "MODEL";
export type PolicyDecision = "ALLOW" | "SANITIZE" | "CONFIRM" | "BLOCK";
export type ActionType =
  | "CLICK"
  | "TYPE"
  | "SCROLL"
  | "SCREENSHOT"
  | "NAVIGATE"
  | "SUBMIT"
  | "DOWNLOAD"
  | "SEND"
  | "PAY"
  | "TRANSFER"
  | "DELETE"
  | "PUBLISH"
  | "PERMISSION_CHANGE";
export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export interface Rect {
  x: number;
  y: number;
  width: number;
  height: number;
}
export interface Region extends Rect {
  hash?: string;
  reason?: string;
}
export interface PageElement {
  id: string;
  tag: string;
  role?: string;
  text?: string;
  type?: string;
  ariaLabel?: string;
  placeholder?: string;
  name?: string;
  value?: string;
  rect: Rect;
  attributes: Record<string, string>;
  visible: boolean;
  enabled: boolean;
  sensitive: boolean;
  sensitiveTypes?: PIIType[];
  /** True only when a protected input currently contains a value. */
  sensitiveValuePresent?: boolean;
}
export interface FormInfo {
  id: string;
  action: string;
  method: string;
  fieldCount: number;
  hasPassword: boolean;
}
export interface IFrameInfo {
  src: string;
  origin: string;
  sameOrigin: boolean;
}
export interface PageContext {
  url: string;
  title: string;
  pageText: string;
  elements: PageElement[];
  forms: FormInfo[];
  iframes: IFrameInfo[];
  changedRegions: Region[];
  screenshotRegions: Region[];
  hiddenText?: string;
  embeddedText?: string;
  sensitiveRegions?: Region[];
  viewport?: {
    width: number;
    height: number;
    devicePixelRatio: number;
    scrollY?: number;
    scrollHeight?: number;
  };
  timestamp: number;
  mutationCount: number;
}
export interface Detection {
  id: string;
  type: PIIType;
  source: DetectionSource;
  confidence: number;
  elementId?: string;
  start?: number;
  end?: number;
  value?: string;
  maskedValue?: string;
  reason: string;
}
export interface BrowserAction {
  id: string;
  type: ActionType;
  target?: {
    elementId?: string;
    x?: number;
    y?: number;
    label?: string;
    sensitive?: boolean;
  };
  value?: string;
  url?: string;
  newTab?: boolean;
  origin: string;
}
export interface UserPolicy {
  deniedOrigins: string[];
  confirmMedium: boolean;
  allowlistedOrigins: string[];
}
export interface PolicyEvidence {
  rule: string;
  detail: string;
  severity: RiskLevel;
}
export interface PolicyInput {
  taskGoal: string;
  detectedData: Detection[];
  pageTrust: number;
  injectionRisk: number;
  proposedAction?: BrowserAction;
  origin: string;
  userPolicy: UserPolicy;
}
export interface PolicyResult {
  decision: PolicyDecision;
  risk: number;
  reasons: string[];
  evidence: PolicyEvidence[];
}
export interface InjectionAssessment {
  risk: number;
  severity: RiskLevel;
  evidence: string[];
  sources: string[];
}
export interface DisclosureRequest {
  taskGoal: string;
  availableContext: PageContext;
}
export interface DisclosureDecision {
  allowedFields: string[];
  sanitizedContext: string;
  reasons: string[];
  detections: Detection[];
  elements: PageElement[];
}
export interface AuditEvent {
  id: string;
  timestamp: number;
  type: "CONTEXT" | "ACTION" | "ERROR";
  origin: string;
  decision?: PolicyDecision;
  summary: string;
  evidence: string[];
}

export interface ActionExecutionResult {
  ok: boolean;
  actionId: string;
  message: string;
  elementId?: string;
}

export type AgentRunState =
  | "IDLE"
  | "RUNNING"
  | "WAITING_CONFIRMATION"
  | "COMPLETED"
  | "STOPPED"
  | "ERROR";

export interface AgentStep {
  timestamp: number;
  phase: "OBSERVE" | "DECIDE" | "ACT" | "WAIT" | "DONE";
  message: string;
  action?: BrowserAction;
  policy?: PolicyResult;
  execution?: ActionExecutionResult;
}

export interface AgentRun {
  id: string;
  taskGoal: string;
  state: AgentRunState;
  step: number;
  maxSteps: number;
  startedAt: number;
  updatedAt: number;
  message: string;
  result?: string;
  steps: AgentStep[];
  pendingActionId?: string;
}
