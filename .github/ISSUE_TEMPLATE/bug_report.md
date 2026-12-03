---
name: Bug report
description: Something broken in zapy
labels: [bug]
body:
  - type: input
    attributes:
      label: zapy version
      description: Output of `pip show zapy` or the commit hash.
  - type: input
    attributes:
      label: Python version
      description: e.g. 3.12.4
  - type: textarea
    attributes:
      label: What happened
      description: What you did, what you expected, what you got (logs help).
  - type: textarea
    attributes:
      label: Minimal reproduction
      description: Smallest snippet that shows it (no credentials, no real JIDs).
  - type: checkboxes
    attributes:
      label: Safety
      options:
        - label: I used a dedicated test number, and pasted no credentials or message content.
          required: true
---
