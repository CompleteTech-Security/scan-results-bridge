# Repository instructions

Read README.md, CONTRIBUTING.md, SECURITY.md and LICENSING.md before changes.
This is optional offline report conversion for node2shell-check issue #14.
Keep the entry point standalone and stdlib-only. No uploads, network requests,
credentials or target execution. Preserve uncertainty and not_tested; do not
fabricate source locations. Keep bounds, privacy projection, stable fingerprints,
input protection and atomic output. Test synthetic reports only.
Run python -m unittest -v, CLI help and git diff --check. Require GitHub Copilot
review and exact-head hosted CI before merge. Never terminate or shut down WSL.

## Cloudflare Agents SDK

Use the project-local skill for agent development. Follow the
[SDK compatibility guide](https://github.com/CompleteTech-Skills/github-repo-sync/blob/e84a07c6672570dac2adde7745bd81c50866e52a/tools/github-code-mode/README.md#cloudflare-sdk-examples)
before adapting the pinned Worker's examples. It covers routing, chat agents,
checkpoints, callable methods, observability, tool inputs, and webhook bodies.
Use the shared read-only GitHub Code Mode runner for repository inspection.
Keep this repository's Python entry point standalone and offline.
