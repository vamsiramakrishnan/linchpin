# Select and run Shop’s test after a Pricing change

From the project root, run `bash optional/bazel/verify.sh` on an isolated Linux worker with Bash, Python 3, Node 24 and Bazel 6.5.0. Set `BAZEL` to an absolute binary path if needed. This fixture uses that release’s built-in `sh_test` and `WORKSPACE` support. Keep the customer’s pinned toolchain and test rules when porting the query.

Bazel needs its built-in dependency archives on first use. A prefilled mirror can supply them through an absolute `BAZEL_DISTDIR` containing `coverage_output_generator-v2.6.zip`, `rules_cc-0.0.2.tar.gz`, `rules_java-5.5.1.tar.gz` and `rules_license-0.0.3.tar.gz`. Bazel checks the digests. The script isolates its cache and ignores local rc files.

For a mirrored worker, add this check to a protected plan and substitute the paths from the worker image. Run `linchpin check bazel --plan /etc/linchpin/quality.toml` followed by `linchpin results RUN_ID --check bazel`. Specifying both paths in the approved argument vector keeps them independent of the caller’s shell.

```toml
[checks.bazel]
argv = ["env", "BAZEL=/opt/bin/bazel", "BAZEL_DISTDIR=/opt/distdir", "bash", "optional/bazel/verify.sh"]
timeout = 180
```

The script stages the sample TypeScript sources in a temporary workspace. Its two targets declare a candidate dependency from the Shop test to Pricing. These are the essential native commands.

```bash
bazel query 'tests(rdeps(//..., //:pricing))' > targets.txt
# Check selection against the required tests before running.
bazel test --target_pattern_file=targets.txt --build_event_json_file=events.ndjson
```

The fixture requires exactly `//:shop_test`. The test loads the two real imports and checks the checkout total and preview against fixed values. Node executes the TypeScript directly. Run the compiler and SCIP check separately for type safety and exact references.

On success, stdout gives the passed target and an artifact directory. On every run, stderr names the directory. Retain `targets.txt`, `events.ndjson`, `test.xml` and `test.log` when present. The original file URIs in the Build Event Protocol point into a deleted sandbox. Copy the retained files to private CI storage before retiring the worker. Logs and events can include paths and build parameters.

Verified locally with Bazel 6.5.0, Node 24.24.0 and a prefilled distribution directory. A temporary change from multiplication to addition made Shop return 353 cents instead of 450 and produced a failing test event. Removing the declared dependency made the query empty and the script stopped before testing.

## Production selection

Run the [reverse query](https://bazel.build/query/language) within each affected checkout against both revisions. Union selected targets with mandatory tests. If loading fails, coverage is incomplete or a required test disappears, widen to the protected suite and report the gap. A query can overselect configuration branches. Verify with the actual build flags. [Configured queries](https://bazel.build/query/cquery) do not support `tests()`. Stream the [Build Event Protocol](https://bazel.build/remote/bep) for large invocations. The small fixture reads its bounded example into memory.
