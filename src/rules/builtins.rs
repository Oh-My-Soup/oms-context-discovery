//! Curated bundled default rules (~24 Rust, TypeScript, Go, and Security rules) (`[P0-12]`).
//!
//! Registered at the lowest priority (`builtin-defaults`) so any user or project rule of the
//! same name overrides the bundled default cleanly. Every regex condition is guaranteed to
//! compile in linear time under Rust's `regex` crate (no backtracking / `ReDoS`).

/// One bundled default rule definition embedded into `oms-context-discovery`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinRuleSource {
    /// Stable rule name (used for `rule://<name>`, override matching, and `disabled_rules`).
    pub name: &'static str,
    /// Raw Markdown source including YAML frontmatter.
    pub content: &'static str,
}

/// Curated set of 24 Rust, TypeScript, Go, and Security default rules.
pub const BUILTIN_RULE_SOURCES: &[BuiltinRuleSource] = &[
    // --- Rust rules (6) ---
    BuiltinRuleSource {
        name: "rs-box-leak",
        content: r#"---
description: Never use Box::leak - it intentionally leaks memory for the process lifetime
condition: "Box::leak"
scope: "tool:edit(*.rs), tool:write(*.rs)"
interruptMode: never
---
Never use `Box::leak` to manufacture a `'static` lifetime. Use `Arc<T>`, owned values, `LazyLock<T>`, or structured lifetimes instead.
"#,
    },
    BuiltinRuleSource {
        name: "rs-future-prelude",
        content: r#"---
description: Use Future from the prelude or a single import instead of std::future::Future
condition: "std::future::Future"
scope: "tool:edit(*.rs), tool:write(*.rs)"
interruptMode: never
---
Prefer `Future` from the standard prelude (or a single `use std::future::Future;`) instead of repeating `std::future::Future` in function signatures.
"#,
    },
    BuiltinRuleSource {
        name: "rs-lazylock",
        content: r#"---
description: Prefer std::sync::LazyLock over once_cell or manual OnceLock static accessors
condition:
  - "once_cell::"
  - "OnceLock::new"
scope: "tool:edit(*.rs), tool:write(*.rs)"
interruptMode: never
---
Prefer `std::sync::LazyLock` over `once_cell` or manual `OnceLock::new()` accessors when the initializer is known at declaration time.
"#,
    },
    BuiltinRuleSource {
        name: "rs-match-ergonomics",
        content: r#"---
description: Prefer match ergonomics instead of dereferencing with match *value
condition: "\\bmatch\\s+\\*"
scope: "tool:edit(*.rs), tool:write(*.rs)"
interruptMode: never
---
Rely on Rust match ergonomics when matching references instead of writing `match *value` with redundant `ref` bindings.
"#,
    },
    BuiltinRuleSource {
        name: "rs-result-type",
        content: r#"---
description: Use Result directly instead of std::result::Result unless disambiguating an alias
condition: "std::result::Result"
scope: "tool:edit(*.rs), tool:write(*.rs)"
interruptMode: never
---
Use `Result<T, E>` directly rather than `std::result::Result<T, E>` unless a module-local `Result` alias shadows the prelude type.
"#,
    },
    BuiltinRuleSource {
        name: "rs-no-unwrap-prod",
        content: r#"---
description: Avoid unwrap() and expect() in production Rust code; propagate typed errors
globs:
  - "**/*.rs"
---
In production Rust code, propagate typed errors with `?`, `ok_or_else`, or explicit handling instead of calling `.unwrap()` or `.expect()`, which panic on unexpected inputs.
"#,
    },
    // --- TypeScript rules (6) ---
    BuiltinRuleSource {
        name: "ts-no-any",
        content: r#"---
description: Avoid explicit any types in TypeScript; use unknown and narrow explicitly
condition: ":\\s*any\\b|\\bas\\s+any\\b"
scope: "tool:edit(*.{ts,tsx}), tool:write(*.{ts,tsx})"
interruptMode: never
---
Never introduce `any` or `as any` casts in TypeScript. Use `unknown` with explicit type guards, discriminated unions, or generics so type safety is preserved.
"#,
    },
    BuiltinRuleSource {
        name: "ts-bare-catch",
        content: r#"---
description: Never swallow errors in an empty catch block without logging or intentional recovery
condition: "catch\\s*(?:\\([^)]*\\))?\\s*\\{\\s*\\}"
scope: "tool:edit(*.{ts,tsx,js,jsx}), tool:write(*.{ts,tsx,js,jsx})"
interruptMode: never
---
Do not leave empty `catch {}` blocks that silently discard errors. Check specific error codes (e.g. `ENOENT`) or propagate/log unexpected failures.
"#,
    },
    BuiltinRuleSource {
        name: "ts-import-type",
        content: r#"---
description: Use import type for type-only imports in TypeScript
globs:
  - "**/*.ts"
  - "**/*.tsx"
---
Mark type-only imports with `import type { ... }` or inline `type` specifiers so bundlers and runtimes can erase them cleanly without circular runtime dependencies.
"#,
    },
    BuiltinRuleSource {
        name: "ts-no-dynamic-import",
        content: r#"---
description: Avoid unnecessary dynamic import() expressions; prefer static top-level imports
condition: "\\bimport\\s*\\("
scope: "tool:edit(*.{ts,tsx}), tool:write(*.{ts,tsx})"
interruptMode: never
---
Prefer static top-level ES imports over dynamic `import(...)` unless lazy loading an optional or heavy runtime surface is strictly required.
"#,
    },
    BuiltinRuleSource {
        name: "ts-promise-with-resolvers",
        content: r#"---
description: Prefer Promise.withResolvers() over new Promise((resolve, reject) => ...)
condition: "new\\s+Promise\\s*\\(\\s*\\("
scope: "tool:edit(*.{ts,tsx}), tool:write(*.{ts,tsx})"
interruptMode: never
---
Prefer `Promise.withResolvers<T>()` over manually hoisting `resolve`/`reject` callbacks out of `new Promise((resolve, reject) => ...)`.
"#,
    },
    BuiltinRuleSource {
        name: "ts-no-test-timers",
        content: r#"---
description: Avoid arbitrary setTimeout sleeps in tests; wait on deterministic signals or mocks
condition: "\\bsetTimeout\\s*\\("
scope: "tool:edit(*.test.{ts,tsx}), tool:write(*.test.{ts,tsx})"
interruptMode: never
---
Avoid `setTimeout` sleeps in tests. Synchronize on explicit promises, channels, events, or fake timers so tests remain fast and flake-free.
"#,
    },
    // --- Go rules (6) ---
    BuiltinRuleSource {
        name: "go-ioutil",
        content: r#"---
description: Do not import deprecated io/ioutil; use os and io packages directly
condition: "\"io/ioutil\""
scope: "tool:edit(*.go), tool:write(*.go)"
interruptMode: never
---
`io/ioutil` has been deprecated since Go 1.16. Use `os.ReadFile`, `os.WriteFile`, `os.ReadDir`, `os.CreateTemp`, and `io.ReadAll` instead.
"#,
    },
    BuiltinRuleSource {
        name: "go-rand-v2",
        content: r#"---
description: Prefer math/rand/v2 over legacy math/rand (and crypto/rand for security)
condition: "\"math/rand\""
scope: "tool:edit(*.go), tool:write(*.go)"
interruptMode: never
---
Prefer `math/rand/v2` over legacy `math/rand` for non-cryptographic randomness; always use `crypto/rand` for tokens, nonces, and keys.
"#,
    },
    BuiltinRuleSource {
        name: "go-range-int",
        content: r#"---
description: Use range over integer (for i := range n) in Go 1.22+ instead of 3-clause counting loops
condition: "for\\s+[A-Za-z_][A-Za-z0-9_]*\\s*:=\\s*0\\s*;\\s*[A-Za-z_][A-Za-z0-9_]*\\s*<\\s*[^;]+;\\s*[A-Za-z_][A-Za-z0-9_]*\\+\\+"
scope: "tool:edit(*.go), tool:write(*.go)"
interruptMode: never
---
In Go 1.22+, prefer `for index := range count` over verbose three-clause `for i := 0; i < count; i++` loops.
"#,
    },
    BuiltinRuleSource {
        name: "go-bench-loop",
        content: r#"---
description: Use b.Loop() in Go 1.24+ benchmarks instead of for i := 0; i < b.N; i++
condition: "b\\.N\\b"
scope: "tool:edit(*_test.go), tool:write(*_test.go)"
interruptMode: never
---
In Go 1.24+, prefer `for b.Loop() { ... }` over manual `for i := 0; i < b.N; i++` loops so setup and compiler dead-code elimination are handled accurately.
"#,
    },
    BuiltinRuleSource {
        name: "go-join-hostport",
        content: r#"---
description: Use net.JoinHostPort instead of fmt.Sprintf("%s:%d") for IPv6 safety
condition: "fmt\\.Sprintf\\(\"%s:%(?:d|s)\""
scope: "tool:edit(*.go), tool:write(*.go)"
interruptMode: never
---
Always use `net.JoinHostPort(host, port)` rather than `fmt.Sprintf("%s:%d", host, port)` so IPv6 literals are properly bracketed.
"#,
    },
    BuiltinRuleSource {
        name: "go-add-cleanup",
        content: r#"---
description: Prefer runtime.AddCleanup over runtime.SetFinalizer in Go 1.24+
condition: "runtime\\.SetFinalizer"
scope: "tool:edit(*.go), tool:write(*.go)"
interruptMode: never
---
Prefer `runtime.AddCleanup` over `runtime.SetFinalizer`: cleanups allow multiple attachments, avoid resurrection cycles, and work with interior pointers.
"#,
    },
    // --- Security rules (6) ---
    BuiltinRuleSource {
        name: "sec-no-shell-injection",
        content: r#"---
description: Never pass interpolated untrusted strings to shell interpreters
condition: "(?:child_process\\.exec|os\\.system|subprocess\\.(?:run|Popen)\\([^\\n]*shell\\s*=\\s*True)"
scope: "tool:edit(*), tool:write(*)"
interruptMode: tool-only
---
Never invoke a shell with interpolated untrusted input. Pass explicit argument arrays directly to `Command::new(program).args(...)` / `execFile` without shell expansion.
"#,
    },
    BuiltinRuleSource {
        name: "sec-no-hardcoded-secrets",
        content: r#"---
description: Never hardcode private keys, cloud access keys, or API secrets in source code
condition: "(?:AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
scope: "tool:edit(*), tool:write(*)"
interruptMode: always
---
Never commit hardcoded private keys, AWS access keys, or API credentials into source files. Load secrets exclusively via brokered secret handles or vault storage.
"#,
    },
    BuiltinRuleSource {
        name: "sec-no-unsafe-rust",
        content: r#"---
description: Avoid unsafe blocks in Rust unless strictly required and audited with SAFETY invariants
condition: "\\bunsafe\\s*\\{"
scope: "tool:edit(*.rs), tool:write(*.rs)"
interruptMode: tool-only
---
Avoid `unsafe` blocks in application and library Rust crates. Prefer `#![forbid(unsafe_code)]` and safe platform abstractions; where FFI truly requires `unsafe`, isolate it and document every `SAFETY` invariant.
"#,
    },
    BuiltinRuleSource {
        name: "sec-sql-parameterized",
        content: r#"---
description: Use parameterized SQL queries instead of string-formatted SQL statements
condition: "(?:SELECT|INSERT|UPDATE|DELETE)\\b[^;\\n]*format!|f\"(?:SELECT|INSERT|UPDATE|DELETE)\\b"
scope: "tool:edit(*), tool:write(*)"
interruptMode: tool-only
---
Always bind query parameters using placeholders (`?`, `$1`) instead of formatting variables into SQL strings.
"#,
    },
    BuiltinRuleSource {
        name: "sec-path-confinement",
        content: r#"---
description: Validate relative paths and block symlink escapes before filesystem I/O
globs:
  - "**/*.rs"
  - "**/*.ts"
  - "**/*.go"
---
Before opening user- or model-supplied paths, validate relative path syntax (rejecting `..`, NUL, backslashes, and absolute paths) and open strictly relative to a confined directory handle without following symlinks (`oms-platform-fs-safe`).
"#,
    },
    BuiltinRuleSource {
        name: "sec-constant-time-compare",
        content: r#"---
description: Use constant-time comparison for MACs, HMACs, tokens, and secret verification
globs:
  - "**/*.rs"
  - "**/*.ts"
  - "**/*.go"
---
Compare cryptographic digests, HMAC tags, and authentication tokens using constant-time equality routines rather than short-circuiting `==` / `!=` comparisons to prevent timing side channels.
"#,
    },
];
