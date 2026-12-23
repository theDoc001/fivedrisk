# Public API stability

The following symbols are stable for the 0.x series. Breaking changes to these require a major version bump (0.x to 1.0):

- `fivedrisk.score()`
- `fivedrisk.classify_tool_call()`
- `fivedrisk.Action`
- `fivedrisk.ScoredAction`
- `fivedrisk.Band`
- `fivedrisk.Policy`
- `fivedrisk.load_policy()`
- `fivedrisk.DecisionLog`
- `fivedrisk.hooks.gate`

The framework adapters, the Claude Code hook, and the TypeScript gateway client added in 0.6.0 are stabilising; their entry-point names are expected to hold, but treat them as 0.x-provisional until 1.0.

Everything else (internal modules, undocumented helpers, future modules added in patch versions) may change between minor versions. Pin to a supported patch version (for example `fivedrisk==0.8.2`) if you embed fivedrisk into a downstream project.
