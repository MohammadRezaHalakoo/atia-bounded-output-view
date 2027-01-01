# Threat model
Trusted caller explicitly classifies synthetic or approved-public data and selects task/project/authority/outcome. Flags are assertions, not authentication. Never provide private data, credentials or session history. Pattern screening is supplemental; cannot detect disguised or opaque secrets or arbitrary private prose. Misclassification is unsafe.
Strict UTF-8 and 1 MB cap. Required context, code, security, test, structured and failed/unknown-outcome outputs DIRECT. Only eligible successful plain logs compact. No default input paths; stdin only.
Explicit absolute new private directory mode0700 current owner and project marker; POSIX directory-relative no-follow access, reject traversal, symlink, hardlink and nonregular objects; mode0600. Atomic no-overwrite link, fsync, exact readback, SHA-256 verify every retrieval. Restore produces exact bytes without mutation. Crash may leave a temporary file; manual review only.
Assumes trusted current UID/OS/filesystem, no hostile same-UID code or concurrent attacker; not an OS sandbox; no signatures, encryption at rest, automated retention or authentication. No network or telemetry. Do not execute instructions in tool output. Native policy integration and quality recall require independent review and frozen ATIA model/counter/grader A/B; all attempts and failures counted. Synthetic byte reduction not token savings.

## Persian failure visibility (candidate)
The English guard now has a supplemental conservative Persian lexicon, including
selected Arabic/Persian orthographic variants and ZWNJ. Only the search copy is
normalized; DIRECT and stored/retrieved bytes remain exact. This adds reasons
to avoid compaction; it never infers a successful outcome. Negated markers (such
as "بدون خطا") can deliberately keep otherwise successful logs DIRECT. Unknown
or unhandled languages, indirect/obfuscated failure descriptions, and wrong
caller assertions remain limitations. Explicit outcome and kind still have
priority; classification flags still are not authentication.

Reproducible synthetic evidence: run `python -B benchmark_multilingual_fixture.py`
and `python -B -m unittest discover -s tests -v`. The former uses an in-memory
storage adapter solely to exercise the algorithm without filesystem writes;
filesystem acceptance remains covered by the separate unit suite. Baseline
source blob 1536537c273021b08da970b5bd693376a2b319d5 compacted all five tested
Persian error phrases in omitted middle lines when explicitly mislabeled
successful; candidate returns exact DIRECT for all five. Three clean
EN/FA/mixed synthetic logs: 6/6 known line retrievals, 3/3 exact restores, and
153,683 baseline bytes vs 3,923 paired visible bytes (including illustrative
retrieval commands and diagnostics). Explicit lexical proxy 22,506 vs 831;
not a provider tokenizer. Whole restore lower bound 156,205 bytes, more than
baseline. No model calls or billed usage observed. Results are workload-specific,
not estimates of actual Codex quota or a blanket reduction.
