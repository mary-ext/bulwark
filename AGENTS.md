Bulwark is a self-hosted, network-wide DNS filtering resolver for home use: a Rust workspace
(`crates/`, `server/`) with a Svelte web UI (`web/`) embedded into the server binary.

## tooling

- manage runtimes and package managers (Rust, Node.js, pnpm) with mise
- `mise run build` — build the release binary, embedding the current `web/dist`
- `mise run lint` — lint and typecheck (clippy + svelte-check)
- `mise run test` — run the Rust tests
- `mise run fmt` — format (rustfmt + oxfmt)
- `mise run client` — regenerate `web/openapi.json` and the web API client; run after changing API
  handlers or any type or rustdoc they expose
- inspect crates with `cargo info <crate>` before adding a new dependency; declare ones shared
  between crates in `[workspace.dependencies]`

## code style

`web/AGENTS.md` has the TypeScript and Svelte counterparts of the Rust rules here.

### formatting and naming

- name new files in kebab-case, except Rust modules, which are snake_case to match their `mod` name
- indent with tabs (spaces allowed for diagrams in comments)
- order struct and enum-variant fields from identity to behavior: discriminant → identifiers → names
  → description → classification/status → data/values → metadata/references; list them in the same
  order in literals and patterns

### structure and control flow

- use bare blocks `{ }` to group related logic and limit variable scope, especially to release lock
  guards early
- use `match` instead of `if`/`else if` chains when branching on a single discriminant
- use `match` or statement-level `if` instead of nested `if` expressions or long `Option`/`Result`
  combinator chains
- delimit sections in larger files with `// #region <name>` and `// #endregion`
- import items from the module that defines them; avoid `pub use` re-exports and glob imports (`use
  super::*` in test modules is fine)

### functions and parameters

- make a parameter an `Option` only if callers pass both `Some` and `None`; require always-passed
  parameters
- split distinct behaviors into separate functions instead of switching behavior on a `bool` flag or
  a parameter's presence
- use positional parameters when types and order are clear; use a settings struct for boolean flags,
  confusable same-typed parameters, or 2+ optional/defaulted parameters (implement `Default` when
  callers rely on defaults)

### types and mutation

- use `as` casts, `unwrap()`, and `#[expect(..., reason = "...")]` only when no cleaner solution
  exists; prefer `From`/`TryFrom`, `?`, and infallible constructors. tests may `unwrap()` freely
- take `&mut` parameters only when the function's name and rustdoc explicitly promise the mutation;
  otherwise borrow immutably, or take ownership and return the new value. `&mut self` methods and
  readers/writers advanced by I/O are exempt

## commits

- format: `<type>: <summary>` — no scopes; append `!` for breaking changes (e.g. `feat!: ...`)
- one logical change per commit; choose the type for the whole change and include related tests and
  comments
- allowed types:
  - `feat`: user-facing additions (UI, API, configuration, filtering syntax)
  - `fix`: bug fixes
  - `refactor`: restructuring without behavior changes
  - `docs`: Markdown documentation
  - `chore`: build, tooling, dependencies, mass autofixes, or standalone tests/comments/rustdoc
- add a body only to explain _why_ when it isn't evident from the diff; keep it brief

## documentation

### prose and comments

- use lowercase in READMEs, comments, rustdoc, and commit messages, except for proper nouns,
  acronyms, and 'I' (user-facing text such as UI copy and error messages is exempt)
- omit boilerplate and obvious restatements in docs and user-facing messages (except where required
  by rustdoc); keep shared explanations in one place
- comment only non-trivial code, explaining _why_

### rustdoc

- document all new public items, including fields and variants, even when brief or obvious, to keep
  hovers and generated docs uniform
- include a `# Errors` section when returning a `Result` and a `# Panics` section when panicking
  (section headings keep the capitalization rustdoc and clippy expect); describe a parameter in
  prose when its name and type don't convey its role
- describe the caller-facing contract and preconditions; keep implementation details and rationale
  in regular comments unless they constrain callers
- keep obvious descriptions to one line and focus detail on what the signature doesn't convey
- for axum handlers: describe what the endpoint does, omit `# Errors`, and document statuses in
  `#[utoipa::path]`. rustdoc on handlers and API types is published in the OpenAPI spec, so write it
  for API consumers

## scratch workspace

- use root `.research/` (gitignored; create if absent) instead of `/tmp` or committed files for
  experiments, analysis, plans, and reference material (e.g. cloned Git repositories) — it is local
  and disposable, so never reference its paths or depend on its contents in committed code,
  documentation, or commit messages
