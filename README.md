# oms-context-discovery

Opt-in project context, skill, rule, declarative slash command discovery, and modular system prompt builder for [OMS](https://github.com/Oh-My-Soup/oms-next).

## Capabilities

- **Project Context & `@import` Expansion**: Ancestor walk-up from `cwd` stopping strictly at VCS repo root (`.git` / `.jj`) and never escaping into `$HOME` or shared temp roots. Uses `oms-platform-fs-safe` symlink-safe reads, deduplicates canonical paths and contained blocks, lists nested `AGENTS.md` files via `walk_confined`, and expands recursive `@path/to/file` imports with depth/cycle/byte bounds while skipping code fences and inline backticks.
- **Skills (`SKILL.md`), `skill://` URI Resolver & Declarative Slash Commands**: Discovers skills across `.oms/skills`, `~/.oms/agent/skills`, `.claude`/`.codex`/`.opencode`/`.agents/skills`, and custom directories with deterministic collision namespacing (`<ns>/<name>`), confined `skill://<name>[/relpath]` resolution, `/skill:<name>` expansion, per-agent skill allowlists, and Markdown-only slash commands including bundled `/review`, `/annotate`, and `/ci-green` templates (zero executable code).
- **Rules Discovery, Bucketing & Bundled Defaults**: Discovers `.oms/rules/*.md` and `.agents/rules/*.md` (plus sticky `RULES.md`), parses frontmatter, buckets into TTSR triggers, `<generic-rules>` always-apply rules (deduplicated against `AGENTS.md`), and on-demand `rule://` `<domain-rules>`, bundles curated Rust/TypeScript/Go/security defaults, and resolves confined `rule://<name>` URIs.
- **Modular System Prompt Builder**: Splits rendered prompts into a cacheable static prefix (with typed `PromptPrefixFingerprint`) plus a trailing dynamic `<project-context>` block; supports `SYSTEM.md`, `SYSTEM_TEMPLATE.md`, `APPEND_SYSTEM.md`, `PERSONALITY.md`, `TITLE_SYSTEM.md`, CLI/per-model overrides, OS/arch/CPU/RAM/cgroup environment facts, optional bounded workspace tree summaries, multi-root workspaces, personality presets (`default|friendly|pragmatic|none`), and synthetic first-turn user-message placement fallback.
- **Declarative Multi-Ecosystem Discovery (`ecosystem`)**: Pure-Rust, symlink-confined discovery across `.claude`/`~/.claude`, `.codex`/`~/.codex`, `.opencode`/`opencode.json[c]`/`~/.config/opencode`, `.agent(s)`, declarative plugins (`oms-plugins`, Agent Plugins 1.0.0 `agent-plugins`, `claude-plugins`), `.mcp.json` server descriptors, and read-only `~/.ssh/config` host inventory metadata — with deterministic precedence/dedup resolution, explicit `DiscoverySource` provenance, `R13` untrusted-content framing, and automatic secret redaction in `Debug`/`Display` and declarative settings (zero JS/TS/shell execution).
- **Reusable `/prompts:<name>` Prompt Templates (`prompts`)**: Discovers Markdown/YAML-frontmatter prompt templates from `.oms/prompts/`, `~/.oms/prompts/`, `<agent_dir>/prompts/`, `.claude/commands/`, `.codex/prompts/`, `.opencode/prompts/`, and `.agent(s)/prompts/` with bounded, single-pass, injection-safe positional (`$1`, `$2`, `$@`, `$ARGUMENTS`, `$@[start:len]`) and named (`{{var}}`, `{{var:-default}}`) argument expansion plus deterministic listing and fuzzy lookup APIs for TUI/CLI autocomplete.

## Development

Requires Rust 1.100.1. Clone `oms-contracts` and `oms-platform` alongside this repository.

```bash
cargo test --all-features
```

## License

[MIT](LICENSE)
