# AGENTS.md

### Data and files

- MUST NOT edit generated files.

### Secrets

- MUST NOT print, log, commit, or hardcode secrets, API keys, tokens, or credentials.
- MUST NOT display contents of sensitive files (`config.yml`, `.env`, `*.pem`, `*.key`, the state
  directory). Redact if referencing. `config.yml` holds real camera logins: read it only with a
  script that keeps every `password` out of the output and out of process arguments.
- Credentials in code are `config::Secret`, whose `Debug` and `Display` print `<redacted>`. URLs
  that carry a login are logged through `redact::url`.

---

## Commands

Plain cargo; there is no task runner.

```sh
# Build the binary into target/debug/hksv-bridge
cargo build
# Run all static checks (CI runs exactly these)
cargo fmt --check && cargo clippy --all-targets -- -D warnings
# Auto-fix static checks
cargo fmt && cargo clippy --all-targets --fix --allow-dirty
# Run all the tests (unit and acceptance)
cargo test

# Run the unit tests only
cargo test --lib
# Run the acceptance tests only, or one of them
cargo test --test acceptance
cargo test --test acceptance motion
```

The acceptance tests need `ffmpeg` on `PATH`, with libx264, libx265 and AAC.

## Code style

### Where does code live?

| What                                              | Where                       |
|---------------------------------------------------|-----------------------------|
| Binary entry point (thin: parse args, call `run`) | src/main.rs                 |
| Config                                            | src/config.rs               |
| HAP: TLV8, pairing, sessions, HTTP, accessories   | src/hap/...                 |
| HomeKit Data Stream                               | src/hds/...                 |
| Camera accessory: services, streaming, recording  | src/camera/...              |
| Camera clients (ONVIF, ...)                       | src/onvif/..., src/client/  |
| Media (ffmpeg, MP4)                               | src/media/...               |
| Acceptance tests                                  | tests/acceptance/*.rs       |
| Test helpers                                      | tests/acceptance/support/   |
| Fakes                                             | tests/acceptance/support/fake_xxx.rs |

### Rules

- Use the shared `reqwest::Client` from `client::http` for all HTTP requests, including in tests.
- Helpers go at the bottom of the file, not the top.
- Watch out for stuttering in naming (`hap::HapServer` → `hap::Server`).
- Test behaviour through public APIs. Unit tests live in a `#[cfg(test)] mod tests` at the bottom of
  the file and use only what the module exports, unless the point is an internal invariant.
- Use the common fakes in all tests for external dependencies (cameras, HomeKit controllers).
- No `unwrap()` or `expect()` outside tests and provably infallible cases; return errors with
  `anyhow::Context` at the binary edge and typed `thiserror` errors inside protocol code.
- Prefer structured concurrency: `tokio::task::JoinSet` and `tokio_util::sync::CancellationToken`
  over detached `tokio::spawn` and hand-rolled channels where possible.
- Bound parallelism with `tokio::sync::Semaphore` (or `buffer_unordered`) when fanning out requests.
- Every spawned process (ffmpeg) is `kill_on_drop(true)` and owned by a task that is cancelled on
  shutdown.

## Testing

Most behaviour is tested by the **acceptance tests**: they run the real binary, built by Cargo for
the integration test (`env!("CARGO_BIN_EXE_hksv-bridge")`), against fakes:

- `fake_camera`: an ONVIF camera (device, media and event services) that serves a test video over
  HTTP and a JPEG snapshot, and lets the test fire motion events.
- `controller`: a HomeKit controller that pairs, verifies, reads and writes characteristics,
  receives events, sets up live streams and receives HKSV recordings over the data stream. It is
  written independently of the bridge's HAP code (its own TLV8, pairing flows, framing and HTTP),
  so a bug cannot hide by being on both sides. The exception is SRP, taken from `hap::srp`, which
  is held to HAP's published test vectors (`src/hap/testdata/srp_vectors.txt`).
- `runner`: starts the binary with a config written into a temporary directory, a scratch
  `HOME`/state directory, mDNS off, and a proxy that catches any request leaving loopback.

Unit tests cover what is awkward to reach from outside: codecs (TLV8, OPACK, MP4 boxes), crypto
against published test vectors, and config parsing.

## Test Assertions

Use [`googletest`](https://docs.rs/googletest) for test assertions, with `#[gtest]` on each test:

- **Prefer `expect_that!`** to keep the test running and collect as many failures as possible in a
  single run.
- **Use `assert_that!` / `?` with `.or_fail()` as gates**: only when failure means the remaining
  assertions are pointless or unsafe (e.g. a missing value would make the next lines panic, or a
  failed pairing means nothing else can be verified).
- Group stages of one scenario into helper functions or separate `#[gtest]` tests sharing a
  fixture; give each stage a clear name.
- **Use matchers** (`eq`, `contains_substring`, `len`, `elements_are!`, `some`, `ok`, `err`, ...)
  over raw boolean expressions.

## expect vs assert

`expect_that!` records the failure and lets the test continue (the test fails at the end): **prefer
it by default**. `assert_that!` panics immediately: use it only as a gate.

The canonical pattern: gate on preconditions, then check everything else:

```rust
use googletest::prelude::*;

#[gtest]
fn pairs_and_reads() -> Result<()> {
    let session = controller.pair(&bridge).await.or_fail()?;   // gate: nothing works unpaired
    let info = session.accessory_info().await.or_fail()?;      // gate: info must exist

    expect_that!(info.name, eq("Front"));
    expect_that!(info.model, contains_substring("DS-2CD"));
    expect_that!(info.services, len(ge(4)));
    Ok(())
}
```

**`assert_eq!`, `assert!` and `unwrap()` are all fatal.** To get the non-fatal equivalent, use
`expect_that!` with the matching matcher:

| Fatal (gate only)                      | Non-fatal equivalent                              |
|----------------------------------------|---------------------------------------------------|
| `assert_eq!(a, b)`                     | `expect_that!(a, eq(b))` or `expect_eq!(a, b)`    |
| `assert!(cond)`                        | `expect_true!(cond)`                              |
| `assert!(r.is_err())`                  | `expect_that!(r, err(anything()))`                |
| `assert!(msg.contains("x"))`           | `expect_that!(msg, contains_substring("x"))`      |
| `assert_eq!(v.len(), 3)`               | `expect_that!(v, len(eq(3)))`                     |
| `assert_eq!(v, vec![a, b])`            | `expect_that!(v, elements_are![eq(&a), eq(&b)])`  |
| `assert_that!(x, m)`                   | `expect_that!(x, m)`                              |

Note: `expect_that!` must run inside a `#[gtest]` test (or a `googletest::verify_current_test_outcome`
scope), including from async code: `#[gtest]` goes above `#[tokio::test]`.

### Message argument

`expect_that!` and `assert_that!` accept a trailing format string that is added to the failure
output. Pass one when the matcher alone does not make the intent obvious: when checking a boolean
derived from non-obvious logic, when the variable name is ambiguous, or in a loop.

```rust
// ❌ Opaque: failure says "false" with no context
expect_true!(got.expires_at < deadline);

// ✅ Clear: failure says what the check was verifying
expect_that!(got.expires_at, lt(deadline), "token must expire before the session deadline");

// ❌ In a loop: impossible to tell which item failed
for item in &items {
    expect_that!(item.state, eq(State::Ready));
}

// ✅ In a loop: failure identifies the offending item
for item in &items {
    expect_that!(item.state, eq(State::Ready), "item {}", item.id);
}
```

Skip the message when the matcher is already self-documenting: `eq`, `len`, `elements_are!` and
`contains_substring` all print the values involved.

### Semantic matchers

Use the most specific matcher for the situation:

| Situation                                 | Matcher                                                  |
|-------------------------------------------|----------------------------------------------------------|
| `Result` must be `Ok` (gate)              | `let v = r.or_fail()?;`                                  |
| `Result` is `Ok` with a value             | `expect_that!(r, ok(eq(&v)))`                            |
| `Result` is an error mentioning something | `expect_that!(r, err(displays_as(contains_substring("x"))))` |
| `Option` is `Some` / `None`               | `expect_that!(o, some(eq(&v)))` / `expect_that!(o, none())` |
| Numeric comparison                        | `gt`, `ge`, `lt`, `le`, `near(v, tolerance)`             |
| String contents                           | `contains_substring`, `starts_with`, `contains_regex`    |
| Collection, ordered                       | `elements_are![...]`                                     |
| Collection, any order                     | `unordered_elements_are![...]`                           |
| Collection contains                       | `contains(eq(&v))`, `superset_of`, `each(...)`           |
| Struct fields                             | `matches_pattern!(Type { field: eq(&v), .. })`           |
| Map entry                                 | `has_entry(key, eq(&v))`                                 |
| Anything else                             | `expect_true!(cond, "what it means")`                    |

For structured data compared whole, derive `PartialEq` + `Debug` and use `eq`, which prints both
values. For JSON, deserialize into a typed struct first, then compare.

### Custom matchers

For domain-specific checks, write a function returning `impl Matcher<T>`, built from existing
matchers (`predicate(...).with_description(...)`) where possible:

```rust
fn is_fragment() -> impl for<'a> Matcher<&'a Mp4Box> {
    predicate(|b: &Mp4Box| b.kind == *b"moof").with_description("is a moof box", "is not a moof box")
}
```

### Test caching

Cargo rebuilds the binary for the acceptance tests whenever its source changes, so they always run
the current code. Tests take a scratch directory each (`tempfile`), pick free ports, and run in
parallel; none may depend on another's state.
