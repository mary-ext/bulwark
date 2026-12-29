TypeScript and Svelte rules for the web UI, on top of the root `AGENTS.md`.

`src/api/generated.ts` and `openapi.json` are generated; change the Rust API and run
`mise run client` instead of editing them.

## code style

### formatting and naming

- name new files in kebab-case, except Svelte components, which are PascalCase to match their tags
- use single quotes for strings; reserve template literals for localization (user-facing strings,
  error messages)
- add trailing commas

### structure and control flow

- always use braces for control statements, including single-line bodies
- use `switch` instead of `if`/`else if` chains when branching on a single discriminant
- use `if` instead of complex ternaries
- prefer direct imports over barrel modules unless tree-shaking is verified to have negligible or no
  bundle-size impact

### functions and parameters

- prefer arrow functions; use method shorthand for object and class methods
- make a parameter optional only if callers both pass and omit it; require always-passed parameters
  and remove unused defaults
- use an options object for boolean flags, confusable same-typed parameters, or 2+
  optional/defaulted parameters

### types and mutation

- use `as Type` or `as const` only to resolve TypeScript errors when no cleaner solution exists
- never mutate arguments or values reachable through them, copy first. mutate only owned values
  (locals, clones, newly created objects) or when the function's name and JSDoc explicitly promise
  it

## documentation

- leave CSS uncommented except for substantial workarounds (browser bugs, non-obvious hacks),
  stating what they work around

### JSDoc

- document all new exported functions, methods, classes, fields, and enums
- include a description, `@param` for every parameter (no dash after the name), `@returns` when
  returning a value, and `@throws` when throwing — even when brief or obvious, to keep hovers
  uniform
- for Svelte components: document props on the props type's fields, omitting `@param`/`@returns`
