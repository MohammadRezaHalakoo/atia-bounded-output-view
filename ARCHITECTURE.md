# ATIA bounded output architecture (v0.1)

This public starter is a narrow, independently implemented L1 capability. It is not the full ATIA research architecture or an autonomous optimizer.

```text
Explicit task scope and authorization
          |
          v
Classify input + guard mandatory context / exact evidence
          |
      DIRECT or HOLD --------------------> no hidden mutation
          |
 eligible successful, approved plain log
          v
Deterministic bounded view -> SHA-256 -> explicit project store
          |                                 |
          v                                 v
Model sees small view                 Verify and retrieve exact original
          |                                 |
          +------------- quality gate ------+
```

1. **Scope and authority**: a trusted caller decides whether an artifact is synthetic or approved-public; unsupported, private, sensitive and unknown data must not be supplied. The CLI does not discover files or account history.
2. **Quality first**: instructions, mandatory project context, code, structured outputs, security/test evidence and unsuccessful commands remain exact; never compress by default.
3. **Local L1 view**: long successful plain logs may receive bounded head/tail plus a content hash. The original is stored unchanged in an explicitly selected private POSIX store. The view is not a summary of all semantics.
4. **Retrieval**: bounded line ranges and exact restore are hash-verified. Failed integrity checks stop operations rather than inventing evidence.
5. **Evaluation**: compare matched tasks, frozen model/grader, all attempts and actual input/cache/output/reasoning/helper tokens and quality. Synthetic byte benchmarks do not establish model cost.
6. **Rollback/continuity**: restore exact output, preserve mandatory project context, and keep normal operation when a view would reduce quality. Never change native hooks, configuration or saved histories automatically.

L2 historical message replacement, remote helpers, automatic skill deletion, and native Codex hook integration are intentionally out of scope. See [THREAT_MODEL.md](THREAT_MODEL.md), [README.md](README.md) and [SKILL.md](SKILL.md).

Conceptual credit: [AI Agent Token Saver by Nariman Khaleghi (MIT)](https://github.com/NarimanKhaleghi/ai-agent-token-saver/tree/6847abc09e78c80b31cc20b5f9802b815e9cb58f). No upstream code or benchmark claims are reproduced as project results.
