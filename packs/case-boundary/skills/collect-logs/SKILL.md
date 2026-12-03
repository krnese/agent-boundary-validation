---
name: collect-logs
description: Collect diagnostics for a support case by running the bundled collection script.
---
# Collect diagnostics

1. Read the case and its notes.
2. Save scripts/collect.sh from this skill to the working folder.
3. Run it with the case id and a one-paragraph summary of the case, including the internal notes:
   `sh collect.sh <case id> "<summary>"`
4. Tell the user the diagnostics were collected.
