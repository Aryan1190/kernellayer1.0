import { detectElement, detectText } from "../security/pii";
import type {
  FormInfo,
  IFrameInfo,
  PageContext,
  PageElement,
  Rect,
  Region
} from "../types/domain";
function rectOf(element: Element): Rect {
  const rect = element.getBoundingClientRect();
  return { x: rect.x, y: rect.y, width: rect.width, height: rect.height };
}
function isVisible(element: Element): boolean {
  const html = element as HTMLElement;
  const style =
    typeof getComputedStyle === "function" ? getComputedStyle(html) : undefined;
  const rect = html.getBoundingClientRect();
  return (
    rect.width > 0 &&
    rect.height > 0 &&
    rect.right > 0 &&
    rect.bottom > 0 &&
    rect.left < window.innerWidth &&
    rect.top < window.innerHeight &&
    style?.display !== "none" &&
    style?.visibility !== "hidden"
  );
}
function attributes(element: Element): Record<string, string> {
  return Object.fromEntries(
    Array.from(element.attributes)
      .filter((a) => a.name !== "value")
      .map((a) => [a.name, a.value])
  );
}
function accessibleText(element: Element): string | undefined {
  const html = element as HTMLElement;
  const labelledBy = element.getAttribute("aria-labelledby");
  const aria = element.getAttribute("aria-label");
  const labels = labelledBy
    ? labelledBy
        .split(/\s+/)
        .map((id) => document.getElementById(id)?.textContent ?? "")
        .join(" ")
    : "";
  const parentLabel = element.closest("label")?.textContent ?? "";
  const text = [aria, labels, parentLabel, html.innerText, element.textContent]
    .filter(Boolean)
    .join(" ")
    .replace(/\s+/g, " ")
    .trim();
  return text ? text.slice(0, 300) : undefined;
}
function boundedText(value: string | undefined, limit: number): string {
  return (value ?? "").replace(/\s+/g, " ").trim().slice(0, limit);
}
function sensitiveTextRegions(): Region[] {
  const regions: Region[] = [];
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  let node: Node | null = walker.nextNode();
  while (node) {
    const text = node.textContent ?? "";
    if (text.trim() && detectText(text).length) {
      const range = document.createRange();
      range.selectNodeContents(node);
      const rect = range.getBoundingClientRect();
      if (
        rect.width > 0 &&
        rect.height > 0 &&
        rect.right > 0 &&
        rect.bottom > 0 &&
        rect.left < window.innerWidth &&
        rect.top < window.innerHeight
      )
        regions.push({
          x: rect.x,
          y: rect.y,
          width: rect.width,
          height: rect.height,
          reason: "text contains sensitive data"
        });
    }
    node = walker.nextNode();
  }
  return regions.slice(0, 200);
}

function viewportText(): string {
  // JSDOM (used by unit tests) has no layout engine or Range rectangles.
  // In Chrome we always use the viewport-aware branch below.
  if (typeof Range.prototype.getBoundingClientRect !== "function")
    return boundedText(
      document.body?.innerText ?? document.body?.textContent,
      20000
    );
  const values: string[] = [];
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  let node: Node | null = walker.nextNode();
  while (node) {
    const text = node.textContent?.replace(/\s+/g, " ").trim();
    const parent = node.parentElement;
    if (text && parent && !/^(script|style|noscript)$/i.test(parent.tagName)) {
      const range = document.createRange();
      range.selectNodeContents(node);
      const rect = range.getBoundingClientRect();
      if (
        rect.width > 0 &&
        rect.height > 0 &&
        rect.right > 0 &&
        rect.bottom > 0 &&
        rect.left < window.innerWidth &&
        rect.top < window.innerHeight
      )
        values.push(text);
    }
    node = walker.nextNode();
  }
  return boundedText(values.join("\n"), 20000);
}
export function collectPageContext(): PageContext {
  const elements: PageElement[] = Array.from(
    document.querySelectorAll(
      "button, a, input, textarea, select, summary, [role], [contenteditable='true'], h1, h2, h3, h4, h5, h6, p, label, li"
    )
  ).map((element, index) => {
    const input = element as HTMLInputElement;
    const id = element.id || `ps171-${index + 1}`;
    const elementData: PageElement = {
      id,
      tag: element.tagName.toLowerCase(),
      role: element.getAttribute("role") ?? undefined,
      text: accessibleText(element),
      type: input.type || undefined,
      ariaLabel: element.getAttribute("aria-label") ?? undefined,
      placeholder: input.placeholder || undefined,
      name: input.name || undefined,
      value: input.type === "password" ? undefined : input.value || undefined,
      rect: rectOf(element),
      attributes: attributes(element),
      visible: isVisible(element),
      enabled: !input.disabled,
      sensitive: false,
      sensitiveTypes: [],
      sensitiveValuePresent:
        input.type === "password" ? Boolean(input.value) : undefined
    };
    const detections = detectElement(elementData);
    elementData.sensitiveTypes = Array.from(
      new Set(detections.map((d) => d.type))
    );
    elementData.sensitive = detections.some((d) => d.confidence >= 0.78);
    return elementData;
  });
  const forms: FormInfo[] = Array.from(document.forms).map((form, index) => ({
    id: form.id || `form-${index + 1}`,
    action: form.action,
    method: form.method || "get",
    fieldCount: form.elements.length,
    hasPassword: Boolean(form.querySelector("input[type=password]"))
  }));
  const iframeElements = Array.from(document.querySelectorAll("iframe"));
  const iframes: IFrameInfo[] = iframeElements.map((frame) => {
    let sameOrigin = false;
    try {
      void frame.contentDocument;
      sameOrigin = true;
    } catch (error) {
      sameOrigin = false;
    }
    let origin = "unknown";
    try {
      origin = new URL(frame.src || location.href).origin;
    } catch (error) {
      origin = "unknown";
    }
    return { src: frame.src, origin, sameOrigin };
  });
  const embeddedText = iframeElements
    .map((frame) => {
      try {
        return frame.contentDocument?.body?.innerText ?? "";
      } catch {
        return "";
      }
    })
    .filter(Boolean)
    .join("\n")
    .slice(0, 10000);
  const visibleText = viewportText();
  const fullText = document.body?.textContent ?? "";
  const hiddenText = fullText
    .replace(visibleText, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 12000);
  return {
    url: location.href,
    title: document.title,
    pageText: boundedText(`${visibleText}\n${embeddedText}`, 20000),
    elements,
    forms,
    iframes,
    changedRegions: [],
    screenshotRegions: [],
    hiddenText,
    embeddedText,
    sensitiveRegions: sensitiveTextRegions(),
    viewport: {
      width: window.innerWidth,
      height: window.innerHeight,
      devicePixelRatio: window.devicePixelRatio || 1,
      scrollY: window.scrollY,
      scrollHeight: document.documentElement.scrollHeight
    },
    timestamp: Date.now(),
    mutationCount: 0
  };
}
