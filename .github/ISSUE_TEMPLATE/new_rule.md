---
name: New Rule / Rule Fix
about: Submit a new YAML rule or fix a false positive/negative
title: "[RULE] "
labels: rule, good first issue
assignees: ''

---

**Is this a new rule or fixing an existing rule?**
- [ ] New Rule
- [ ] Fixing False Positive (Flagged safe code)
- [ ] Fixing False Negative (Missed vulnerable code)

**The Vulnerable Code Pattern**
What code is the AI generating that we need to catch?
```python
# Paste the vulnerable code here
```

**Proposed Source, Sink, or Sanitizer (Optional but highly appreciated!)**
See CONTRIBUTING.md for the format:
```yaml
  - {id: ..., engine: taint, name: ..., arg: 0, kind: ..., severity: ..., cwe: CWE-..., requires_import: [...]}
```

**What prompt should the user give their LLM to fix this?**
(e.g., "Use parameterized queries", "Pass command arguments as a list")