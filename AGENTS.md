# Collector development and releases

- The active Python and Go collectors are listed in `client/collector_release.json`. Read it instead of assuming unversioned filenames.
- Treat changes within one unsealed task as one release.
- Every collector or detection-rule update must advance the shared version and update the release date (Asia/Shanghai). Both source filenames include `vMAJOR.MINOR.PATCH_YYYYMMDD`; internal constants must match.
- After editing an existing release, run `python3 client/tools/release_collectors.py bump --version <next-version> --date <YYYY-MM-DD>`. This updates both constants, renames both source files, and refreshes documented/UI entry points.
- Keep `client/rules/services.yaml` and `client/go/services.yaml` byte-identical. Run Python tests and `go test ./...` from `client/go/`, then `sh client/go/build.sh` to build versioned platform binaries into `client/releases/vMAJOR.MINOR.PATCH_YYYYMMDD/` and seal source fingerprints.
- Build checks reject changes to a sealed version. Never bypass this by editing or deleting fingerprints; use `bump`.
- Adjust Docker/Ansible integration when changing release layout. The collector must remain deployable as one Python file or one Go executable plus optional rules.
- Retain read-only, bounded detection. Do not execute discovered business programs to query versions. A residual directory alone is not proof of installation. PID=null means no running process was identified, not proof that systemd/Windows auto-start is disabled.
