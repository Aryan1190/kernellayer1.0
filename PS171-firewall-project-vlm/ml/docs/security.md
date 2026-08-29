# Security notes

Page content is always untrusted. The injection detector supplies evidence and risk; it never becomes the policy authority. Passwords, card candidates, and auth tokens are sanitized by default. Payments, transfers, deletion, and other critical actions are blocked by default; external communication requires confirmation.

The MVP requests `<all_urls>` to capture the active tab for the local browser sensor and visual scan. A production store submission should narrow matches to the user’s chosen sites and document the permission rationale. Model weights may be downloaded from the pinned Hugging Face revision, but captured page content is processed locally and is not uploaded.
