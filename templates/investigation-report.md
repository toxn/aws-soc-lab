# Investigation report

Copy this file into `reports/` (ignored by git) or anywhere outside the repo.
Use UTC for every timestamp. If you do not know something, write `unknown`
instead of guessing. A short honest report beats a long speculative one.

---

**Incident ID:**
**Date opened:**
**Analyst:**
**Status:** open / contained / closed
**Severity:** low / medium / high / critical

## 1. Summary

Two or three sentences. What happened, to what, and what you did about it.
Write this last, even though it goes first.

## 2. Scope and data

| Item | Value |
|---|---|
| AWS account | |
| Regions | |
| Log sources | CloudTrail Event history / S3 trail / both |
| Time window (UTC) | |
| Events reviewed | |

## 3. Timeline

| Time (UTC) | Event | Identity | Source IP | Outcome |
|---|---|---|---|---|
| | | | | |
| | | | | |

Only include events that move the story forward. The raw log is the appendix,
not the timeline.

## 4. What happened

Describe the path from first signal to last. If you think a credential was
stolen, say which one and when it was first used. If you cannot prove a step,
mark it as suspected.

**Confirmed:**

**Suspected:**

## 5. Evidence

Link or paste the exact evidence so someone else can check your work.

- Event IDs:
- S3 object paths:
- Relevant `eventName` values:
- Source IPs and what you know about them (ASN, VPN, corporate egress):

## 6. Impact

| Question | Answer |
|---|---|
| What was accessed? | |
| What was changed or deleted? | |
| Was logging interrupted? If so, for how long? | |
| Is data exposure confirmed, suspected, or ruled out? | |

## 7. Detection assessment

| Question | Answer |
|---|---|
| Which signal started the investigation? | |
| Time from first malicious event to detection | |
| What should have fired but did not? | |
| What fired but was noise? | |

## 8. Response actions

| Action | Owner | Time (UTC) | Result |
|---|---|---|---|
| Contained / disabled | | | |
| Credentials rotated | | | |
| Logging restored | | | |
| Access reviewed | | | |

## 9. Follow-ups

- [ ] Owner, due date, and the change that prevents a repeat
- [ ] Detection or alerting improvement
- [ ] Documentation fix

## 10. Appendix

Raw commands, filters, and exports. Keep it boring and reproducible.
