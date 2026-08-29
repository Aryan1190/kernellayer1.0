import { collectPageContext } from "../browser/collector";
import { detectElement } from "../security/pii";
import type {
  ActionExecutionResult,
  BrowserAction,
  PageContext
} from "../types/domain";
const contentWindow = window as Window & {
  __kernelLayerContentLoaded?: boolean;
};
if (!contentWindow.__kernelLayerContentLoaded) {
  contentWindow.__kernelLayerContentLoaded = true;
  let mutationCount = 0;
  let timer: number | undefined;
  const report = async () => {
    try {
      const context: PageContext = collectPageContext();
      context.mutationCount = mutationCount;
      await chrome.runtime.sendMessage({ type: "PS171_CONTEXT", context });
    } catch {
      // The extension may be reloading or the page may be tearing down.
      // The popup/background can request a fresh context on the next run.
    }
  };
  const observer = new MutationObserver(() => {
    mutationCount += 1;
    if (timer !== undefined) window.clearTimeout(timer);
    timer = window.setTimeout(() => void report(), 350);
  });
  observer.observe(document.documentElement, {
    subtree: true,
    childList: true,
    attributes: true,
    characterData: true
  });
  void report();
  const agentSelector =
    "button, a, input, textarea, select, summary, [role], [contenteditable='true'], h1, h2, h3, h4, h5, h6, p, label, li";
  function elementForId(elementId: string): HTMLElement | undefined {
    const direct = document.getElementById(elementId);
    if (direct) return direct as HTMLElement;
    const candidates = Array.from(document.querySelectorAll(agentSelector));
    const generated = /^ps171-(\d+)$/.exec(elementId);
    if (!generated) return undefined;
    return candidates[Number(generated[1]) - 1] as HTMLElement | undefined;
  }
  function elementForAction(action: BrowserAction): HTMLElement | undefined {
    if (action.target?.elementId) return elementForId(action.target.elementId);
    if (action.target?.x === undefined || action.target.y === undefined)
      return undefined;
    return document.elementFromPoint(action.target.x, action.target.y) as
      HTMLElement | undefined;
  }
  function elementIsSensitive(element: HTMLElement): boolean {
    const input = element as HTMLInputElement;
    const data = {
      id: element.id || "action-target",
      type: input.type,
      name: input.name,
      placeholder: input.placeholder,
      ariaLabel: element.getAttribute("aria-label") ?? undefined,
      attributes: Object.fromEntries(
        Array.from(element.attributes).map((attribute) => [
          attribute.name,
          attribute.value
        ])
      ),
      text: element.innerText || element.textContent || undefined,
      value: input.type === "password" ? undefined : input.value
    } as const;
    return detectElement(data).some(
      (detection) => detection.confidence >= 0.78
    );
  }
  function executeAction(action: BrowserAction): ActionExecutionResult {
    try {
      const element = elementForAction(action);
      if (["CLICK", "TYPE", "SUBMIT"].includes(action.type) && !element)
        return {
          ok: false,
          actionId: action.id,
          message: "The requested DOM element is no longer present."
        };
      if (element && !element.isConnected)
        return {
          ok: false,
          actionId: action.id,
          message: "Target is detached."
        };
      if (element) {
        const rect = element.getBoundingClientRect();
        const style = getComputedStyle(element);
        if (
          rect.width <= 0 ||
          rect.height <= 0 ||
          style.visibility === "hidden" ||
          style.display === "none"
        )
          return {
            ok: false,
            actionId: action.id,
            message: "Target is not visible.",
            elementId: action.target?.elementId
          };
        if ((element as HTMLButtonElement | HTMLInputElement).disabled === true)
          return {
            ok: false,
            actionId: action.id,
            message: "Target is disabled.",
            elementId: action.target?.elementId
          };
        element.scrollIntoView({ block: "center", inline: "center" });
      }
      if (action.type === "CLICK" && element) {
        if (elementIsSensitive(element))
          return {
            ok: false,
            actionId: action.id,
            message: "Sensitive controls cannot be activated by the agent.",
            elementId: action.target?.elementId
          };
        element.click();
        return {
          ok: true,
          actionId: action.id,
          message: "DOM click dispatched.",
          elementId: action.target?.elementId
        };
      }
      if (action.type === "TYPE" && element) {
        if (!action.value || elementIsSensitive(element))
          return {
            ok: false,
            actionId: action.id,
            message: "The agent cannot type into sensitive controls.",
            elementId: action.target?.elementId
          };
        const input = element as HTMLInputElement | HTMLTextAreaElement;
        if ("value" in input) {
          const prototype = Object.getPrototypeOf(input) as { value?: unknown };
          const descriptor = Object.getOwnPropertyDescriptor(
            prototype,
            "value"
          );
          descriptor?.set?.call(input, action.value);
          input.dispatchEvent(new Event("input", { bubbles: true }));
          input.dispatchEvent(new Event("change", { bubbles: true }));
        } else if (element.isContentEditable) {
          element.textContent = action.value;
          element.dispatchEvent(
            new InputEvent("input", { bubbles: true, data: action.value })
          );
        }
        return {
          ok: true,
          actionId: action.id,
          message: "Text entered into the DOM control.",
          elementId: action.target?.elementId
        };
      }
      if (action.type === "SUBMIT" && element) {
        if (elementIsSensitive(element))
          return {
            ok: false,
            actionId: action.id,
            message: "Sensitive forms cannot be submitted by the agent.",
            elementId: action.target?.elementId
          };
        if (element instanceof HTMLFormElement) element.requestSubmit();
        else element.click();
        return {
          ok: true,
          actionId: action.id,
          message: "Submit action dispatched.",
          elementId: action.target?.elementId
        };
      }
      if (action.type === "SCROLL") {
        window.scrollTo({
          left: action.target?.x ?? window.scrollX,
          top: action.target?.y ?? window.scrollY,
          behavior: "smooth"
        });
        return {
          ok: true,
          actionId: action.id,
          message: "Page scroll started."
        };
      }
      return {
        ok: false,
        actionId: action.id,
        message: `Action ${action.type} is handled by the extension background.`
      };
    } catch (error) {
      return {
        ok: false,
        actionId: action.id,
        message:
          error instanceof Error
            ? error.message
            : "The page rejected the requested action."
      };
    }
  }
  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message === "PS171_GET_CONTEXT") {
      try {
        sendResponse(collectPageContext());
      } catch {
        sendResponse(undefined);
      }
      return false;
    }
    if (
      typeof message === "object" &&
      message !== null &&
      (message as { type?: string }).type === "PS171_RESOLVE_ACTION_TARGET"
    ) {
      const action = (message as { action: BrowserAction }).action;
      const element = elementForAction(action);
      if (!element) {
        sendResponse({});
        return false;
      }
      const candidates = Array.from(document.querySelectorAll(agentSelector));
      const index = candidates.indexOf(element);
      const input = element as HTMLInputElement;
      sendResponse({
        elementId:
          element.id || (index >= 0 ? `ps171-${index + 1}` : undefined),
        label: (
          element.getAttribute("aria-label") ||
          element.innerText ||
          element.textContent ||
          ""
        )
          .replace(/\s+/g, " ")
          .trim()
          .slice(0, 200),
        sensitive: elementIsSensitive(element),
        inputType: input.type || undefined
      });
      return false;
    }
    if (
      typeof message === "object" &&
      message !== null &&
      (message as { type?: string }).type === "PS171_EXECUTE_DOM_ACTION"
    ) {
      sendResponse(
        executeAction((message as { action: BrowserAction }).action)
      );
      return false;
    }
    return false;
  });
}
