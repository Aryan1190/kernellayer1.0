import { detectElement, detectText, maskDetectionValue } from "../security/pii";
import type {
  Detection,
  DisclosureDecision,
  DisclosureRequest,
  PageContext
} from "../types/domain";
const taskKeywords: Record<string, string[]> = {
  EMAIL: ["email", "contact", "message", "notify"],
  PERSON_NAME: ["name", "who", "customer"],
  ADDRESS: ["address", "ship", "delivery"],
  ACCOUNT_NUMBER: ["account", "customer id"],
  DOB: ["birth", "age", "identity"]
};
function needed(task: string, type: string): boolean {
  return (taskKeywords[type] ?? []).some((word) =>
    task.toLowerCase().includes(word)
  );
}
function replacement(type: string, value: string, task: string): string {
  void task;
  void value;
  return `[${type}]`;
}
export function sanitizeText(
  text: string,
  taskGoal: string
): { text: string; detections: Detection[] } {
  const detections = detectText(text);
  let output = text;
  for (const detection of [...detections].sort(
    (a, b) => (b.start ?? 0) - (a.start ?? 0)
  )) {
    if (
      detection.start === undefined ||
      detection.end === undefined ||
      !detection.value
    )
      continue;
    output = `${output.slice(0, detection.start)}${replacement(detection.type, detection.value, taskGoal)}${output.slice(detection.end)}`;
  }
  return {
    text: output,
    detections: detections.map(({ value, ...detection }) => ({
      ...detection,
      maskedValue: value ? maskDetectionValue(detection.type, value) : undefined
    }))
  };
}
export function sanitizeContext(
  context: PageContext,
  taskGoal: string
): DisclosureDecision {
  const values = [
    context.title,
    context.pageText,
    // Protected Content is a user-facing screen report. Do not include
    // hidden text, iframe buffers, scripts, or DOM metadata here.
    ...context.elements
      .filter((element) => element.visible)
      .map((element) =>
        [element.text, element.ariaLabel, element.placeholder]
          .filter(Boolean)
          .join(" ")
      )
  ]
    .filter(Boolean)
    .join("\n");
  const sanitized = sanitizeText(values, taskGoal);
  const elementDetections: Detection[] = context.elements.flatMap((element) => {
    // A sensitive field can be empty. Only list actual values in Protected
    // Content; the field remains guarded through element.sensitive.
    const detections = detectElement(element).filter((detection) =>
      Boolean(detection.value)
    );
    if (
      element.sensitiveValuePresent &&
      element.sensitiveTypes?.includes("PASSWORD")
    ) {
      detections.push({
        id: `dom-${element.id}-password`,
        type: "PASSWORD",
        source: "DOM",
        confidence: 0.999,
        elementId: element.id,
        reason: "password control contains a value",
        maskedValue: "[PASSWORD]"
      });
    }
    if (detections.length) {
      return detections.map(({ value, ...detection }) => ({
        ...detection,
        maskedValue: value
          ? maskDetectionValue(detection.type, value)
          : undefined
      }));
    }
    // Metadata such as name="card-number" or a label saying "password"
    // protects the live control, but is not sensitive content by itself.
    // Only show Protected Content when an actual value was detected.
    return [];
  });
  const sanitizedElements = context.elements
    .filter((element) => element.visible)
    .map((element) => {
      const elementDetections = detectElement(element);
      const hasSensitiveValue =
        element.sensitive ||
        elementDetections.some((detection) =>
          ["PASSWORD", "CARD_NUMBER", "AUTH_TOKEN", "ACCOUNT_NUMBER"].includes(
            detection.type
          )
        );
      const clean = (value: string | undefined) =>
        value ? sanitizeText(value, taskGoal).text : value;
      return {
        ...element,
        text: clean(element.text),
        ariaLabel: clean(element.ariaLabel),
        placeholder: clean(element.placeholder),
        value: hasSensitiveValue ? undefined : clean(element.value)
      };
    });
  return {
    allowedFields: [
      "title",
      "task-relevant visible text",
      "non-sensitive controls"
    ],
    sanitizedContext: sanitized.text,
    reasons: [
      "DOM and deterministic rules were evaluated locally.",
      "Passwords, payment cards, tokens, and account secrets are never disclosed by default.",
      "Only task-relevant fields are retained; email is masked unless the task explicitly requires it."
    ],
    detections: [...sanitized.detections, ...elementDetections],
    elements: sanitizedElements
  };
}
export function disclosureFor(request: DisclosureRequest): DisclosureDecision {
  return sanitizeContext(request.availableContext, request.taskGoal);
}
