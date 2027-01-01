# ATIA Bounded Output View 0.1 — review starter
Original Python 3.10+ stdlib CLI on POSIX. Reversible small view of explicitly approved large successful plain logs. No HOME/config/session scan, credentials, hooks, networking, telemetry, or L2. No fork or copied code.
Use an existing private parent and a new project store; replace absolute path and DIGEST placeholders:
    python -B -m unittest discover -s tests -v
    python -B atia_bounded_output_view.py init --project fixture --store /absolute/project/store --classification synthetic --authorized
    python -B atia_bounded_output_view.py view --project fixture --store /absolute/project/store --classification synthetic --authorized --kind log --outcome success < synthetic.log
    python -B atia_bounded_output_view.py retrieve --project fixture --store /absolute/project/store --classification synthetic --authorized --digest DIGEST --start 3210 --end 3210
    python -B atia_bounded_output_view.py restore --project fixture --store /absolute/project/store --classification synthetic --authorized --digest DIGEST > restored.log
Exit 0: diagnostic JSON stderr, DIRECT/RESTORED/RETRIEVED stdout exact bytes, COMPACT compact JSON pointer. Exit 2: HOLD no output. Input ≤1 MB; view ≤8192 B; retrieval ≤100 lines/32768 B. Restore is exact stdout, no original mutation. No auto deletion or external rollback. Classification and authorization are caller assertions, not authentication. See threat model. Byte savings are not measured model tokens, quota or cost. Independent review required before release.
Inspired by Nariman Khaleghi's MIT AI Agent Token Saver (pinned link in NOTICE); original independent code, no upstream results claimed as ours.
