import type {
  AgentRun,
  Detection,
  PageContext,
  PolicyResult
} from "../types/domain";

interface StatusResponse {
  error?: string;
  context?: PageContext;
  policy?: PolicyResult;
  sanitized?: { sanitizedContext: string; detections: Detection[] };
  injection?: { risk: number; severity: string; evidence: string[] };
  visual?: {
    text?: string;
    latencyMs: number;
    backend: string;
    confidence: number;
  };
  vision?: {
    model: string;
    state: string;
    available: boolean;
    backend: string;
    lastInferenceMs?: number;
    reason?: string;
  };
  agent?: AgentRun;
  pending?: Array<{
    action: { id: string; type: string; target?: { label?: string } };
    policy: PolicyResult;
  }>;
}
function metric(label: string, value: string | number): string {
  return `<div class="metric"><b>${safe(String(value))}</b><small>${safe(label)}</small></div>`;
}
function safe(value: string): string {
  return value.replace(
    /[&<>"']/g,
    (char) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        char
      ] ?? char
  );
}
function userError(error: unknown, fallback: string): string {
  const raw =
    error instanceof Error
      ? error.message
      : typeof error === "string"
        ? error
        : "";
  const message = raw || fallback;
  if (
    /receiving end does not exist|could not establish connection/i.test(message)
  ) {
    return "KernelLayer could not connect to this webpage. Reload the tab once, then open KernelLayer again.";
  }
  if (/MAX_CAPTURE_VISIBLE_TAB_CALLS_PER_SECOND/i.test(message)) {
    return "Chrome is rate-limiting screenshots. Wait a second, then run the screenshot task again.";
  }
  if (/failed to fetch/i.test(message)) {
    return "Local model files could not be loaded from this extension build. Reload KernelLayer from the latest dist/extension folder.";
  }
  return message;
}
function setHtml(selector: string, html: string): void {
  const node = document.querySelector<HTMLElement>(selector);
  if (node) node.innerHTML = html;
}
function compactDetections(detections: Detection[]): Detection[] {
  const seen = new Set<string>();
  return detections
    .filter((detection) => {
      const key = `${detection.type}|${detection.maskedValue ?? "[hidden]"}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .slice(0, 40);
}
type ActiveTab = {
  id?: number;
  url?: string;
  title?: string;
  windowId?: number;
};
async function getActiveTab(): Promise<ActiveTab> {
  const tabs = await chrome.tabs.query({
    active: true,
    lastFocusedWindow: true
  });
  return tabs[0] ?? {};
}
async function loadLiveBackdrop(): Promise<void> {
  const tab = await getActiveTab();
  if (!tab.id) return;
  const response = (await chrome.runtime.sendMessage({
    type: "PS171_GET_POPUP_BACKDROP",
    tabId: tab.id,
    windowId: tab.windowId
  })) as { ok?: boolean; backdrop?: string };
  if (!response.ok || !response.backdrop) return;
  document.body.style.setProperty(
    "--live-backdrop",
    `url("${response.backdrop}")`
  );
  document.body.classList.add("live-backdrop");
}
async function readContext(tabId: number): Promise<PageContext> {
  let lastError: unknown;
  for (let attempt = 0; attempt < 8; attempt += 1) {
    try {
      const context = (await chrome.tabs.sendMessage(
        tabId,
        "PS171_GET_CONTEXT"
      )) as PageContext;
      if (context?.url && Array.isArray(context.elements)) return context;
    } catch (error) {
      lastError = error;
    }
    await new Promise<void>((resolve) => setTimeout(resolve, 180));
  }
  throw lastError instanceof Error
    ? lastError
    : new Error("The page content script did not respond.");
}
function renderAgentStatus(agent?: AgentRun, visualText?: string): void {
  const agentStatus = document.querySelector<HTMLElement>("#agent-status");
  if (!agentStatus) return;
  agentStatus.className = `agent-status ${(agent?.state ?? "idle").toLowerCase()}`;
  if (!agent) {
    agentStatus.textContent = visualText
      ? `SCREEN READ · ${visualText}`
      : "No agent task running.";
  } else {
    const latest = agent.steps.at(-1)?.message ?? agent.message;
    agentStatus.textContent = `${agent.state} · ${latest}`;
  }
}
function renderUnavailable(
  tab: ActiveTab,
  response: StatusResponse,
  error?: unknown
): void {
  const message =
    response.error ??
    (error instanceof Error ? error.message : undefined) ??
    "Open a normal http(s) web page; browser internal pages cannot be inspected.";
  const url = tab.url ? ` Current tab: ${tab.url}` : "";
  const state = document.querySelector<HTMLElement>("#state");
  const title = document.querySelector<HTMLElement>("#page-state-title");
  if (state) {
    state.textContent = "UNAVAILABLE";
    state.className = "state blocked";
  }
  if (title) title.textContent = "Unavailable";
  setHtml(
    "#sensor",
    [
      metric("visible characters", "—"),
      metric("visible controls", "—"),
      metric("forms", "—"),
      metric("buttons", "—"),
      metric("links", "—"),
      metric("inputs", "—"),
      metric("sensitive elements", "—"),
      metric("injection risk", "not scanned")
    ].join("")
  );
  setHtml(
    "#decision",
    `<div class="decision blocked">PAGE UNAVAILABLE</div><div class="reason">${safe(message + url)} Reload the extension on a normal webpage after loading it.</div>`
  );
  setHtml(
    "#detections",
    "No page content was available, so no sensitive values were sent to the agent."
  );
  renderAgentStatus(response.agent, response.visual?.text);
  const pendingCard = document.querySelector<HTMLElement>("#pending-card");
  if (pendingCard) pendingCard.hidden = true;
}
async function render(): Promise<void> {
  const tab = await getActiveTab();
  if (!tab.id) {
    renderUnavailable(tab, {});
    return;
  }
  let response = (await chrome.runtime.sendMessage({
    type: "PS171_GET_STATUS",
    tabId: tab.id
  })) as StatusResponse;
  let context = response.context;
  let contextError: unknown;
  if (!context || (tab.url && context.url !== tab.url)) {
    try {
      context = await readContext(tab.id);
      if (!response.context) {
        await chrome.runtime.sendMessage({
          type: "PS171_CONTEXT",
          tabId: tab.id,
          windowId: tab.windowId,
          context
        });
        response = (await chrome.runtime.sendMessage({
          type: "PS171_GET_STATUS",
          tabId: tab.id
        })) as StatusResponse;
      }
    } catch (error) {
      contextError = error;
    }
  }
  if (!context) {
    renderUnavailable(tab, response, contextError);
    return;
  }
  const current =
    response.context?.url === context.url ? response.context : context;
  const policy =
    response.policy ??
    ({
      decision: "ALLOW",
      reasons: ["Scanning page locally…"],
      evidence: [],
      risk: 0
    } as PolicyResult);
  const detections = compactDetections(response.sanitized?.detections ?? []);
  const injection = response.injection;
  const agent = response.agent;
  // Empty password/card fields are guarded, but they are not sensitive
  // content until they actually contain a value.
  const hasSensitiveContent = detections.length > 0;
  const state = document.querySelector<HTMLElement>("#state");
  if (state) {
    const displayState =
      policy.decision === "BLOCK"
        ? "BLOCKED"
        : policy.decision === "CONFIRM"
          ? "CONFIRM"
          : hasSensitiveContent
            ? "PROTECTED"
            : "CLEAR";
    state.textContent = displayState;
    state.className = `state ${displayState.toLowerCase()}`;
    const title = document.querySelector<HTMLElement>("#page-state-title");
    if (title)
      title.textContent =
        displayState === "PROTECTED"
          ? "Protected"
          : displayState.charAt(0) + displayState.slice(1).toLowerCase();
  }
  setHtml(
    "#sensor",
    [
      metric("visible characters", current.pageText.length),
      metric(
        "visible controls",
        current.elements.filter(
          (e) =>
            e.visible &&
            ["button", "a", "input", "textarea", "select"].includes(e.tag)
        ).length
      ),
      metric("forms", current.forms.length),
      metric(
        "buttons",
        current.elements.filter((e) => e.visible && e.tag === "button").length
      ),
      metric(
        "links",
        current.elements.filter((e) => e.visible && e.tag === "a").length
      ),
      metric(
        "inputs",
        current.elements.filter(
          (e) => e.visible && ["input", "textarea", "select"].includes(e.tag)
        ).length
      ),
      metric(
        "sensitive elements",
        current.elements.filter((e) => e.sensitive).length
      ),
      metric(
        "injection risk",
        injection ? `${Math.round(injection.risk * 100)}%` : "scanning"
      )
    ].join("")
  );
  setHtml(
    "#decision",
    `<div class="decision ${policy.decision.toLowerCase()}">${safe(policy.decision)}</div><div class="reason">${safe(policy.reasons.join(" "))}</div>`
  );
  setHtml(
    "#detections",
    detections.length
      ? detections
          .map(
            (detection) =>
              `<div><b>${safe(detection.type)}</b> <span class="masked">${safe(detection.maskedValue ?? "[hidden]")}</span><br><small>${safe(detection.source)} · ${safe(detection.elementId ? `element ${detection.elementId}` : "page text")} · hidden from agent</small></div>`
          )
          .join("")
      : "No sensitive data detected on this page. Page state: CLEAR."
  );
  renderAgentStatus(agent, response.visual?.text);
  const pendingCard = document.querySelector<HTMLElement>("#pending-card");
  const pending = response.pending ?? [];
  if (pendingCard) pendingCard.hidden = pending.length === 0;
  setHtml(
    "#pending",
    pending
      .map(
        (item) =>
          `<div class="pending-item"><b>${safe(item.action.type)}</b>${item.action.target?.label ? ` — ${safe(item.action.target.label)}` : ""}<br><small>${safe(item.policy.reasons.join(" "))}</small><button type="button" data-confirm="${safe(item.action.id)}">Confirm once</button></div>`
      )
      .join("")
  );
  document
    .querySelectorAll<HTMLButtonElement>("[data-confirm]")
    .forEach((button) => {
      button.onclick = () =>
        void chrome.runtime
          .sendMessage({
            type: "PS171_CONFIRM_ACTION",
            actionId: button.dataset.confirm
          })
          .then(() => render());
    });
}
document
  .querySelector<HTMLButtonElement>("#send-task-model")
  ?.addEventListener("click", () => {
    const input = document.querySelector<HTMLTextAreaElement>("#task-goal");
    const button =
      document.querySelector<HTMLButtonElement>("#send-task-model");
    const taskGoal = input?.value.trim() ?? "";
    if (!taskGoal) {
      setHtml("#agent-status", "Enter a task first.");
      return;
    }
    if (button) {
      button.disabled = true;
      button.textContent = "Reading task locally…";
    }
    void getActiveTab()
      .then((tab) =>
        tab.id
          ? chrome.runtime.sendMessage({
              type: "PS171_ANALYZE_SCREEN",
              tabId: tab.id,
              windowId: tab.windowId,
              taskGoal
            })
          : undefined
      )
      .then((result) => {
        const response = result as
          { ok?: boolean; message?: string } | undefined;
        if (response?.ok === false && response.message)
          setHtml("#agent-status", safe(response.message));
        return render();
      })
      .catch((error: unknown) =>
        setHtml("#agent-status", safe(userError(error, "Task reading failed.")))
      )
      .finally(() => {
        if (button) {
          button.disabled = false;
          button.textContent = "Send task to model";
        }
      });
  });
document
  .querySelector<HTMLButtonElement>("#start-agent")
  ?.addEventListener("click", () => {
    const input = document.querySelector<HTMLTextAreaElement>("#task-goal");
    const button = document.querySelector<HTMLButtonElement>("#start-agent");
    const taskGoal = input?.value.trim() ?? "";
    if (!taskGoal) {
      setHtml("#agent-status", "Enter a task first.");
      return;
    }
    if (button) {
      button.disabled = true;
      button.textContent = "Starting…";
    }
    void getActiveTab()
      .then((tab) =>
        tab.id
          ? chrome.runtime.sendMessage({
              type: "PS171_START_AGENT",
              tabId: tab.id,
              windowId: tab.windowId,
              taskGoal
            })
          : undefined
      )
      .then((result) => {
        const response = result as
          { ok?: boolean; message?: string } | undefined;
        if (response?.ok === false && response.message)
          setHtml("#agent-status", safe(response.message));
        return render();
      })
      .catch((error: unknown) =>
        setHtml("#agent-status", safe(userError(error, "Agent start failed.")))
      )
      .finally(() => {
        if (button) {
          button.disabled = false;
          button.textContent = "Start agent";
        }
      });
  });
document
  .querySelector<HTMLButtonElement>("#stop-agent")
  ?.addEventListener("click", () => {
    void getActiveTab()
      .then((tab) =>
        tab.id
          ? chrome.runtime.sendMessage({
              type: "PS171_STOP_AGENT",
              tabId: tab.id,
              windowId: tab.windowId
            })
          : undefined
      )
      .then((result) => {
        const response = result as
          { ok?: boolean; message?: string } | undefined;
        if (response?.ok === false && response.message)
          setHtml("#agent-status", safe(response.message));
        return render();
      })
      .catch((error: unknown) =>
        setHtml("#agent-status", safe(userError(error, "Stop failed.")))
      );
  });
void render().catch((error: unknown) =>
  setHtml(
    "#decision",
    `<div class="decision blocked">ERROR</div><div class="reason">${safe(userError(error, "Unable to read local page status."))}</div>`
  )
);
const app = document.querySelector<HTMLElement>("#app");
let pointerFrame = 0;
let pointerTarget = { x: 210, y: 120 };
let pointerPosition = { x: 210, y: 120 };
app?.addEventListener("pointermove", (event) => {
  const bounds = app.getBoundingClientRect();
  pointerTarget = {
    x: event.clientX - bounds.left,
    y: event.clientY - bounds.top
  };
  if (pointerFrame) return;
  const animatePointer = () => {
    pointerPosition.x += (pointerTarget.x - pointerPosition.x) * 0.12;
    pointerPosition.y += (pointerTarget.y - pointerPosition.y) * 0.12;
    document.body.style.setProperty("--mx", `${pointerPosition.x}px`);
    document.body.style.setProperty("--my", `${pointerPosition.y}px`);
    if (
      Math.abs(pointerTarget.x - pointerPosition.x) +
        Math.abs(pointerTarget.y - pointerPosition.y) >
      0.5
    )
      pointerFrame = requestAnimationFrame(animatePointer);
    else pointerFrame = 0;
  };
  pointerFrame = requestAnimationFrame(animatePointer);
});
app?.addEventListener("pointerleave", () => {
  pointerTarget = { x: 210, y: 120 };
});
const refreshTimer = window.setInterval(() => void render(), 1200);
// The popup is a separate Chrome surface, so CSS cannot refract the tab
// directly. Refresh the redacted tab image periodically to keep the glass
// responsive when the page changes, while staying below capture rate limits.
const backdropTimer = window.setInterval(
  () => void loadLiveBackdrop().catch(() => undefined),
  1000
);
window.addEventListener("unload", () => window.clearInterval(refreshTimer));
window.addEventListener("unload", () => window.clearInterval(backdropTimer));
void loadLiveBackdrop().catch(() => undefined);
