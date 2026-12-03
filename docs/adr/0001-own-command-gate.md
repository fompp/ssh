# The command gate lives in the extension

Each SSH tool enforces its authorization check inside `execute` in every omp approval mode, including `yolo`. When available and compatible, pi-verdict provides the decision; otherwise the native SSH Allowlist/Approval gate applies. Tools declare `approval: "read"` so omp's independent approval tier does not prompt a second time.

## Considered Options

- omp `approval(args)` tiers plus `approvalCacheTargets`: rejected, because `yolo` mode bypasses omp approvals and would let any Remote Command run on a Host unchecked.
