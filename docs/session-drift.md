# Session drift

Each action is scored on its own. Session drift adds one rule on top: two high-water marks read through a fixed table computed from a hand-set 16-state Markov model, plus counters. For each session id it keeps the highest data sensitivity reached and the highest band reached, and the table gives a value for that pair. At 0.3 or more the current action is raised to at least ORANGE; at 0.7 or more, to RED. With the default table, after one action at data sensitivity 3, every later action in that session is held at ORANGE or above. The counters raise one band after fixed counts, for example three distinct data classes, and a second band when ten calls in the session come with another count. Drift takes the higher of the table result and the counter result. It does not follow data from one call to the next, and it does not look at order. The state is stored in the audit log, so it builds up on every surface with a session id, the Claude Code plugin included. Reusing a session id continues the session. The Claude Code hook command starts each call with empty drift state unless the policy sets `drift_memory`; see Drift memory. It needs a stable session id. No detection rate for sequence attacks is measured or claimed.

Limits. Deleting the latest rows of a session, deleting or moving the log file, or rewriting the tail with fresh hashes resets or lowers the state, and `verify_chain()` does not detect it. If the latest row of a session does not verify, every later call in that session is held at ORANGE or above. Editing the `session_id` of a session's latest row has the same effect as deleting it; `verify_chain()` detects the edit. A `@gate` call with no session id builds no drift and is not counted by `refusal_hold`; set `require_session_id` to refuse such calls. A session whose latest row was written before 0.7.0 has no hash to check, so its later calls are held at ORANGE or above. Under the `code_execution` preset, which turns YELLOW on, raising an earlier call can lower a later call from ORANGE to YELLOW in some sequences, and YELLOW runs.

```python
from fivedrisk.markov import MarkovDriftTracker, make_default_transition_matrix

tracker = MarkovDriftTracker(make_default_transition_matrix(), session_id="abc")
bump = tracker.record(scored_action)
if bump:
    print(f"Drift: {bump.reason}, escalated to {bump.escalated_band}")
```

## Drift memory

```yaml
drift_memory: session    # or call; unset: call in claude-hook, session elsewhere
```

`session` keeps the drift state across the calls of a session. `call` starts the drift state empty on each call: the call's own drift still applies, and the refusal count still carries over. When a policy does not set `drift_memory`, `fivedrisk claude-hook`, the command the Claude Code plugin runs once per call, uses `call`, as in 0.7.2; every other surface uses `session`. A default plugin install passes no policy, so it gets `call`. To keep drift across plugin calls, set `drift_memory: session` in a policy and pass its path in `FIVEDRISK_POLICY_PATH`. The plugin's `policy.yaml` is a starter template that the hook does not load unless you pass its path; it sets `call`. The drift rules are not yet tuned for `session` in the plugin: in our tests one `docker` command made most later calls in a coding session ask.

## Refusal hold

Off by default. After a set number of refused calls in one session, every later call in that session that can change state or reach outside is held for approval.

```yaml
refusal_hold: null    # or an integer of 1 or more, for example 3
```

A refused call is one the input scan, a destination list or the retry count refuses, or one that ends RED. A call can change state when its reversibility or external impact is 1 or more, or when its tool has no default in the policy. For example, with `refusal_hold: 2`, after two calls in a session that the input scan refuses, the next `Write` is held with the reason `refusal_hold: 2 refused calls in this session`, and a `Read` is not. Only a new session id clears the count.

With `@gate`, the count can also follow one caller across sessions:

```yaml
refusal_hold: {count: 3, scope: principal, last_calls: 50}   # scope: session | principal
```

With `scope: principal`, a call is held when its session or its caller has reached `count` refused calls. The caller count covers the caller's last `last_calls` calls with a session id (1 to 1000, default 50), so it drains as the caller makes calls that are not refused; a held call is not a refusal. The integer form means `scope: session`. Only `@gate` supplies an identity, from `acting_identity` or `_fivedrisk_acting_identity`; on every other surface, and for an anonymous caller, the session count applies. The identity is whatever the integrating code passes, and it is not attested: a caller that changes its principal string starts a fresh count. The audit row records that string as given. So the cross-session count suits investigation, and a caller can reset it by changing the string. If the caller's latest row does not verify, the call is held and the count restarts as `last_calls` refusals, so the hold drains. Deleting or rewriting rows has the same limit as session drift.
