# Capability doc — maglia

- **Server:** maglia 0.1.0 (`ai.qompass/maglia`) — **not an MCP server**
- **Implementation:** none (no MCP implementation exists in the tree; the binary is a plain Rust HTTP service, `#![forbid(unsafe_code)]`, no rmcp)
- **Protocol era:** 2026-07-28 (the era the card claims; the binary speaks no MCP era at all)
- **Transport:** HTTP over TCP for the actual service; the card's claimed stdio transport is not served
- **Surface of record:**
  - The installed binary at `/opt/maglia/bin/maglia-coord`
  - The installed specs at `/opt/maglia/specs/server.json` and `/opt/maglia/specs/agent-card.json` (generated 2026-12-11, `sourceCommit` `01da786`)
  - This repo's source at `main` (`5295235`)
- **Probe basis: SOURCE-DERIVED — the live probe failed, and the failure is the finding.**
  - A live probe on 2026-12-11 spawned the card invocation of record (`/opt/maglia/bin/maglia-coord`, no args) over stdio and sent `server/discover`, `tools/list`, `prompts/list`, `resources/list`, and `resources/templates/list` for era 2026-07-28.
  - The process exited `rc=1` before answering any message; stdout was empty; stderr was exactly its usage line (quoted in §2).
  - Every claim below therefore traces to source in this tree or to the installed specs — file named where it matters.
- **Correction of record:**
  - Maglia is not a mail store and carries no mail surface of any kind.
  - Maglia is the estate's multi-node post-quantum VPN: kernel WireGuard data plane, Rosenpass hybrid Classic McEliece + ML-KEM-768 key plane, and an estate-built coordination plane (`README.md`).
  - The enrolled binary, `maglia-coord`, is that coordination plane: a service that distributes keys and policy but never sees traffic.
  - The installed specs say this themselves: `maglia-coord` "is a coordination server, not an MCP stdio server; the card is a discovery record" (`/opt/maglia/specs/server.json`, `description`).
- **Scope:** this doc is descriptive and prescriptive only; it changes no code.

---

## Format spec — the fixed section set for every fleet capability doc

- Every fleet MCP server carries one capability doc in its repo's docs, following this exact section set, in this order:
  - **0. Header**
    - Server name, version, registry name, implementation, protocol era, transport
    - The surface of record (installed binary / card / specs) and the date of the probe the doc rests on
    - Example:
    ```markdown
    # Capability doc — maglia

    - **Server:** maglia 0.1.0 (`ai.qompass/maglia`) — **not an MCP server**
    - **Implementation:** none (no MCP implementation exists in the tree)
    - **Protocol era:** 2026-07-28 (claimed by the card; not spoken by the binary)
    - **Transport:** HTTP over TCP (actual); stdio (claimed by the card, not served)
    - **Surface of record:** the installed binary at `/opt/maglia/bin/maglia-coord` (probe attempted 2026-12-11; source-derived — the probe failed, see header)
    ```
  - **1. Instructions**
    - The server's `instructions` string, drafted to the surveyed pattern (see the fleet instructions survey)
    - First line ≤ 250 chars carrying the key rule (some clients show only the first 250 chars of a deferred server's first line)
    - Call rules paired with skip rules
    - Failure behaviour stated
    - Total ≤ 2,048 chars (the known client truncation ceiling)
    - The doc prints the string verbatim and its two counts
    - Example (excerpt — the string as it would be entered if an MCP wrapper existed, first line shown; maglia has no `get_info` to enter it in):
    ```json
    "instructions": "Do not treat maglia as an MCP server: maglia-coord is the PQ VPN coordination service, not an MCP stdio server — it serves no tools, prompts, or resources, and a bare launch exits with its HTTP-service usage.\n…"
    ```
  - **2. Capability declarations**
    - Field by field, alphabetical (completions, experimental, extensions, logging, prompts, resources, tools)
    - Current declaration (from a live discover/probe or the code)
    - Recommended declaration
    - The behaviour that backs it — or why it stays undeclared
    - No recommended declaration without the behaviour that backs it
    - Example (one field, as maglia would enter it — which is to say, it enters nothing, because no discover result exists):
    ```json
    "tools": {}
    ```
    - Example (the field's doc entry):
    ```markdown
    - **Current:** undeclared — no discover result exists to declare it in
    - **Recommended:** stay undeclared
    - **Why:** `tools/list` was never answered; the binary exited with its usage line. There is no tool surface to declare.
    ```
  - **3. Per-tool annotations**
    - A table over *every* tool from a live `tools/list`
    - The four hints (readOnly, destructive, idempotent, openWorld)
    - Current value (or "unset → spec default") and recommended value
    - Each justified by what the tool does in code
    - The meaning of each hint, with its spec citation
    - Example (the full live table for maglia is empty — there are no tools; the nearest real surface, the HTTP verbs of `crates/maglia-coord/src/main.rs`, is tabulated separately and is not an annotation surface):
    ```markdown
    | Tool | readOnly | destructive | idempotent | openWorld | Justification |
    |---|---|---|---|---|---|
    | _(none — the live `tools/list` probe received no answer; the binary exited rc=1)_ | — | — | — | — | — |
    ```
    ```json
    "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
    ```
  - **4. Completions candidates**
    - Which prompt arguments / resource-template variables should complete, and from which server-held set
    - If no surface exists where completions apply, the doc says so plainly, with the evidence
    - Example (the exchange a candidate would serve, if a prompt surface ever existed):
    ```json
    → { "method": "completion/complete",
        "params": {
          "ref": { "type": "ref/prompt", "name": "enrol" },
          "argument": { "name": "host", "value": "pri" } } }

    ← { "result": { "completion": {
          "values": ["primo"],
          "total": 1, "hasMore": false } } }
    ```
    - Example (the no-surface verdict, as this doc states it in §4):
    ```markdown
    - **Verdict: none.** No MCP surface exists at all: the live probe received no answer to `prompts/list` or `resources/templates/list` because the binary is not an MCP server — there is no argument surface a `completion/complete` handler could serve.
    ```
  - **5. Structured-output candidates**
    - Which tools should declare `outputSchema` and return `structuredContent` (schema shape sketched for the top candidates)
    - Which stay text, and why
    - Example (one candidate's declaration — the shape the HTTP `GET /netmap` response already carries, sketched for a hypothetical future MCP wrapper; no tool exists to declare it on today):
    ```json
    "outputSchema": { "type": "object", "properties": { "netmap": { "type": "object" }, "signature": { "type": "string" } }, "required": ["netmap"] }
    ```
  - **6. Gaps summary**
    - The delta between current and recommended, ordered by value
    - The implementation backlog this doc creates
    - Example (one gap entry):
    ```markdown
    - **1. The card enrols a non-MCP binary as an MCP stdio server.**
      - Any client wired from the card spawns a process that exits with a usage line.
      - Fix: reclassify the enrolment as a discovery record for a non-MCP service (an Owner act), or commission a real MCP wrapper.
    ```

---

## 1. Instructions

- **Current state: none — and no place to put one.**
  - No `server/discover` result exists: the live probe (2026-12-11) received no answer to any MCP message.
  - In source, there is no `get_info`, no `ServerHandler`, and no MCP dependency anywhere in the workspace:
    - The workspace `Cargo.toml` members are `crates/maglia-core`, `crates/maglia-agent`, `crates/maglia-coord`, with dependencies `base64`, `ed25519-dalek`, `serde`, `serde_json`, `sha2` only.
    - A grep over `*.rs` / `*.toml` / `*.md` (excluding `target/` and `.git/`) for `mcp`, `modelcontext`, `rmcp`, `ServerHandler`, `get_info` finds no MCP implementation; the only MCP mentions are of Bacchetta, a different server that is maglia's enrolment front-end (`README.md`).
  - The binary's entry point is `crates/maglia-coord/src/main.rs`: `parse_args()` requires `<enrol|data> --policy P --policy-commit SHA --ca-key K --valkey HOST:PORT --listen ADDR:PORT`, and `run()` binds a `TcpListener` — an HTTP service shell, not a stdio server.
- **The drafted string below is DRAFT ONLY and conditional:**
  - It is written for the case an MCP wrapper for maglia is ever commissioned; entering it today is impossible, because there is no `get_info` to enter it in.
  - Its first rule is therefore a stop rule: it tells a client that meets this enrolment that no MCP surface exists.
- **Counts:** 1,310 chars total; first line 208 chars.
- **Cite:** [MCP schema — `instructions` on the discover/initialize result](https://modelcontextprotocol.io/specification/2026-07-28/schema)
- **What you enter** (only in a future wrapper's `get_info`; maglia enters nothing today):

```json
"instructions": "Do not treat maglia as an MCP server: maglia-coord is the PQ VPN coordination service, not an MCP stdio server — it serves no tools, prompts, or resources, and a bare launch exits with its HTTP-service usage.\nMaglia is the estate's multi-node post-quantum VPN: kernel WireGuard data plane, Rosenpass hybrid Classic McEliece + ML-KEM-768 key plane, and the estate-built coordination plane that distributes keys and policy but never sees traffic.\nCoordination happens over its HTTP listeners, not MCP: enrol mode serves POST /enrol only; data mode serves GET /netmap, GET /audit, POST /presence, POST /schedule, and POST /audit-alert, each on its own listener — a verb on the wrong listener is WRONG_LISTENER.\nEnrolment credentials are minted by Bacchetta, maglia's enrolment front-end; do not invent credentials, policy, or a CA key, and never ask the coordination plane to see traffic.\nIf you need an MCP surface for maglia, stop: none exists in the installed build. Use Bacchetta's MCP tools for device-registry work, and report the missing maglia surface instead of calling HTTP verbs as if they were tools.\nIf maglia-coord exits with its usage line, that is the expected result of launching it without <enrol|data> --policy --policy-commit --ca-key --valkey --listen — not an MCP transport failure to retry."
```

- **Drafting notes:**
  - Every fact in the string traces to `README.md` (the three planes; Bacchetta as enrolment front-end) or to `crates/maglia-coord/src/main.rs` (the two modes, the six HTTP verbs, the listener-separation rule and its `WRONG_LISTENER` refusal, the required argument set).
  - No tool names appear in the string, because there are no tools to name; naming the HTTP verbs as tools would be the exact error this doc exists to prevent.

## 2. Capability declarations

- **Source:** the live probe (no discover result was returned) and the installed specs.
- **Current declarations, as returned:**
  - None. There is no discover result. The probe transcript is, in full:
    - stdout: empty
    - stderr: `maglia-coord: usage: maglia-coord <enrol|data> --policy P --policy-commit SHA --ca-key K --valkey HOST:PORT --listen ADDR:PORT`
    - exit code: 1
- **What the card claims instead** (`/opt/maglia/specs/server.json` + `agent-card.json`):
  - `name`: `ai.qompass/maglia`, `version`: `0.1.0`, package `maglia-coord` `0.1.0`, transport `stdio`
  - The card's invocation: `command: /opt/maglia/bin/maglia-coord`, `args: []`, `protocolEra: 2026-07-28`, `transport: stdio`
  - That invocation cannot work: with `args: []` the binary prints its usage and exits, because its real argument contract (mode, policy, policy-commit, CA key, Valkey address, listen address) is mandatory (`parse_args()`, `crates/maglia-coord/src/main.rs`).
  - The same specs' `description` field states the truth: maglia-coord "is a coordination server, not an MCP stdio server; the card is a discovery record carrying the /opt invocation of record."
- **Net:**
  - Every field below is undeclared in the only sense that matters — there is no MCP server to declare it.
  - The gap is not any single field; it is the enrolment itself (§6, gap 1).

### completions

- **Current:** undeclared — no discover result exists to declare it in
- **Recommended:** stay undeclared
- **Why:**
  - No surface exists for completions to attach to: no prompts and no resource templates exist, and the probe received no answer to `prompts/list` or `resources/templates/list` (see §4).
  - Declaring it would promise a handler on a server that does not speak MCP at all.
- **Cite:** [MCP — Completion](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/completion)
- **What you enter** (maglia enters nothing):

```json
"completions": {}
```

### experimental

- **Current:** undeclared — no discover result exists to declare it in
- **Recommended:** stay undeclared
- **Why:**
  - The service offers no experimental MCP capability, standard or otherwise.
  - Its real surface is six HTTP verbs (`crates/maglia-coord/src/main.rs`, `route()`), which no MCP capability field describes.
- **Cite:** [MCP schema — `experimental` capability map](https://modelcontextprotocol.io/specification/2026-07-28/schema)
- **What you enter** (maglia enters nothing):

```json
"experimental": {}
```

### extensions

- **Current:** undeclared in MCP terms — no discover result exists
  - The agent card's `capabilities.extensions` entry (`https://qompass.ai/extensions/mcp-interface/v1`) is an A2A-card extension carrying invocation facts; it is not an MCP `capabilities.extensions` declaration, and the card itself says no A2A endpoint exists and the interface is "MCP over stdio" — which the binary does not serve.
- **Recommended:** stay undeclared
- **Why:**
  - No MCP extension is implemented in source; there is no UI resource, no tasks surface, and no event surface.
  - The card extension should be corrected as part of §6 gap 1, not mirrored into a discover result that does not exist.
- **Cite:** [MCP — Extensions overview](https://modelcontextprotocol.io/extensions/overview)
- **What you enter** (maglia enters nothing):

```json
"extensions": {}
```

### logging

- **Current:** undeclared — no discover result exists to declare it in
- **Recommended:** stay undeclared
- **Why:**
  - The service emits no `notifications/message`; its diagnostics are a startup line on stdout (`maglia-coord <mode> listening on <addr>`) and request/accept errors on stderr (`crates/maglia-coord/src/main.rs`, `run()`).
  - Logging is also deprecated in the 2026-07-28 era.
- **Cite:** [MCP — Logging](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/logging)
- **What you enter** (maglia enters nothing):

```json
"logging": {}
```

### prompts

- **Current:** undeclared — no discover result exists to declare it in
- **Recommended:** stay undeclared
- **Why:**
  - The service defines no prompts; the probe received no answer to `prompts/list`.
  - Its guidance to callers belongs, conditionally, in the §1 draft — not in prompt templates it does not have.
- **Cite:** [MCP — Prompts](https://modelcontextprotocol.io/specification/2026-07-28/server/prompts)
- **What you enter** (maglia enters nothing):

```json
"prompts": { "listChanged": false }
```

### resources

- **Current:** undeclared — no discover result exists to declare it in
- **Recommended:** stay undeclared
- **Why:**
  - The service serves no resources; the probe received no answer to `resources/list` or `resources/templates/list`.
  - The nearest analogue, the signed netmap, is an HTTP response body (`GET /netmap` → `CoordService::netmap`, `crates/maglia-coord/src/lib.rs`), not an MCP resource: it has no URI, no `resources/read`, and no subscription story.
- **Cite:** [MCP — Resources](https://modelcontextprotocol.io/specification/2026-07-28/server/resources)
- **What you enter** (maglia enters nothing):

```json
"resources": {}
```

### tools

- **Current:** undeclared — no discover result exists to declare it in
- **Recommended:** stay undeclared
- **Why:**
  - The service exposes no tools; the probe received no answer to `tools/list`.
  - Its verbs are HTTP routes dispatched by method + path in `route()` (`crates/maglia-coord/src/main.rs`), with no input schemas, no annotations, and no MCP framing.
- **Cite:** [MCP — Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
- **What you enter** (maglia enters nothing):

```json
"tools": {}
```

## 3. Per-tool annotations

- **Source:** live `tools/list` against the installed server — **0 tools**, because the probe received no MCP answer at all: the binary exited `rc=1` with its usage line before any message was answered.
- **In source:** there are no tool definitions, no annotation helpers, and no MCP code in any crate (`crates/maglia-coord`, `crates/maglia-core`, `crates/maglia-agent`).
- **Defaults:** "spec default" never applies, because there are no tools for defaults to describe.
- **Cite:** [MCP — Tools (annotations)](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
- **What you enter** (maglia enters nothing; the profile below is shown only as the format's reference shape):

```json
"annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
```

- **What each hint means** (spec wording, [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)):
  - **`readOnlyHint`** — if true, the tool does not modify its environment.
    - Default when omitted: **false**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`destructiveHint`** — if true, the tool may perform destructive updates to its environment; if false, the tool performs only additive updates.
    - Meaningful only when `readOnlyHint` is false.
    - Default when omitted: **true**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`idempotentHint`** — if true, calling the tool repeatedly with the same arguments will have no additional effect on its environment.
    - Meaningful only when `readOnlyHint` is false.
    - Default when omitted: **false**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`openWorldHint`** — if true, the tool may interact with an "open world" of external entities; if false, the tool's domain of interaction is closed.
    - The schema's own example: the world of a web search tool is open, whereas that of a memory tool is not.
    - Default when omitted: **true**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **Standing caveat (the schema's own note):** all annotation properties are *hints* — they are not guaranteed to faithfully describe tool behaviour, and clients should never make tool-use decisions based on annotations received from untrusted servers.
    - Cite: [MCP — Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)

### The full live tool table

| Tool | readOnly | destructive | idempotent | openWorld | Justification |
|---|---|---|---|---|---|
| _(none — the live `tools/list` probe received no answer; the binary exited rc=1)_ | — | — | — | — | There are no MCP tools on this surface to annotate. |

### The real surface, for the record — HTTP verbs (not MCP tools, no annotations apply)

- **Source:** `route()` in `crates/maglia-coord/src/main.rs`, over `CoordService` in `crates/maglia-coord/src/lib.rs`.
- **Listener law:** enrol verbs only on the bootstrap listener, data verbs only on the overlay listener; a verb on the wrong listener returns `404 {"error":"WRONG_LISTENER"}`, and an unknown verb returns `404 {"error":"NO_SUCH_VERB"}`.

| Verb | Listener | Effect (from the handler) |
|---|---|---|
| `POST /enrol` | enrol | Enrols a peer: validates the enrolment request, issues a countersigned certificate, records the peer (`CoordService::enrol`). A write. |
| `GET /netmap` | data | Returns the signed netmap for the mesh (`CoordService::netmap`). A read. |
| `GET /audit` | data | Returns the audit dump (`CoordService::audit_dump`). A read. |
| `POST /presence` | data | Records a peer presence report (`CoordService::presence`). A write. |
| `POST /schedule` | data | Records a peer schedule report (`CoordService::schedule`). A write. |
| `POST /audit-alert` | data | Records an audit alert from a peer agent (`CoordService::audit_alert`). A write. |

- **Verdict:** no annotation recommendation is made or makable.
  - If an MCP wrapper is ever commissioned over these verbs, annotations must be derived per verb from the handlers above at that time — the enrol verb in particular is a credential-issuing write and must never inherit a blanket read profile.

## 4. Completions candidates

- **Verdict: none — plainly, with the evidence.**
- **Why:**
  - Completions attach to prompt arguments and resource-template variables.
  - No MCP surface exists at all: the live probe received no answer to `prompts/list` or `resources/templates/list`, because the binary is not an MCP server.
  - There is no argument surface a `completion/complete` handler could serve, so the `completions` capability stays undeclared (§2).
- **The near-miss worth recording:**
  - The policy's host set (`Policy` / `PolicyHost`, `crates/maglia-coord/src/lib.rs`) is a server-held set that *looks* like a completions source.
  - But it is configuration loaded from a file at startup, not a prompt argument or a resource-template variable, and completions do not apply to either HTTP routes or tool arguments.
  - If an MCP wrapper ever grows a prompt taking a host argument, that argument becomes the first real candidate, completing from the loaded policy.
  - Until then: nothing to build.
- **Cite:** [MCP — Completion](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/completion)
- **What you enter** (the exchange shape, for when a surface exists — maglia serves none today):

```json
→ { "method": "completion/complete",
    "params": {
      "ref": { "type": "ref/prompt", "name": "enrol" },
      "argument": { "name": "host", "value": "pri" } } }

← { "result": { "completion": {
      "values": ["primo"],
      "total": 1, "hasMore": false } } }
```

## 5. Structured-output candidates

- **Verdict: none — there are no tools to declare an `outputSchema` on.**
- **Why:**
  - `outputSchema` and `structuredContent` are properties of MCP tool results; maglia has no tools and returns no tool results.
  - The service's actual outputs are already structured, over HTTP: `respond_result()` in `crates/maglia-coord/src/main.rs` serialises every success as a JSON body with status `200`, and every `CoordError` as `{"error":"<wire_name>"}` with the error's own HTTP status.
  - That discipline needs no MCP schema to be machine-readable by its real clients (peer agents), which parse those bodies today.
- **If a wrapper is ever commissioned, the top candidates, in order:**
  - **Candidate 1 — a netmap tool wrapping `GET /netmap`** (the signed netmap is the coordination plane's central artefact; shape from `SignedNetmap` / `Netmap` in `crates/maglia-core/src/lib.rs` and `CoordService::netmap`)
    - **What you enter:**
    ```json
    "outputSchema": { "type": "object", "properties": { "netmap": { "type": "object" }, "signature": { "type": "string" } }, "required": ["netmap"] }
    ```
  - **Candidate 2 — an enrol tool wrapping `POST /enrol`** (the receipt is the issued certificate; shape from `EnrolResponse` in `crates/maglia-coord/src/lib.rs`)
    - **What you enter:**
    ```json
    "outputSchema": { "type": "object", "properties": { "certificate": { "type": "object" }, "peer": { "type": "object" } }, "required": ["certificate"] }
    ```
  - **Candidate 3 — an audit tool wrapping `GET /audit`** (shape from `AuditEntry` in `crates/maglia-coord/src/lib.rs`)
    - **What you enter:**
    ```json
    "outputSchema": { "type": "object", "properties": { "entries": { "type": "array", "items": { "type": "object" } } }, "required": ["entries"] }
    ```
  - Field sets above are sketches only, to be pinned from the handlers' return values at implementation time; no such tools exist today.
- **What stays text: the usage line, deliberately.**
  - The bare-launch usage message is a human-facing operator error on stderr, not a tool result.
  - It is also, today, the only response a card-wired MCP client will ever see from this binary — which is §6 gap 1, not a schema problem.
- **Cite:** [MCP — Tools (`outputSchema` / `structuredContent`)](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)

## 6. Gaps summary — the backlog this doc creates, ordered by value

- **1. The enrolment presents a non-MCP binary as an MCP stdio server.**
  - `/opt/maglia/specs/server.json` and `agent-card.json` enrol `ai.qompass/maglia` with transport `stdio`, era `2026-07-28`, and invocation `/opt/maglia/bin/maglia-coord` with `args: []`.
  - The binary is an HTTP coordination service: with no args it prints its usage and exits `rc=1` (proven live, 2026-12-11); with correct args it binds a TCP listener and never reads stdio.
  - Any client or card-driven config generator that trusts the enrolment spawns a dead process and reads the failure as a transport error.
  - The specs' own `description` already states the truth ("not an MCP stdio server; the card is a discovery record") — the structured invocation fields contradict it.
  - Fix (an Owner act, not doc work): reclassify the enrolment so its structured fields say discovery-record / non-MCP, or commission a real MCP wrapper and enrol that. Until one of those lands, this doc is the correction of record.
- **2. The card invocation omits the binary's mandatory argument contract.**
  - Even as a discovery record, the card cannot start the service it names: mode, `--policy`, `--policy-commit`, `--ca-key`, `--valkey`, and `--listen` are all required (`parse_args()`, `crates/maglia-coord/src/main.rs`), and none appears in the card.
  - Fix: record the argument contract in the enrolment (names only — never values for `--ca-key` or policy material), or state plainly in the structured fields that the invocation is not self-sufficient.
- **3. No `instructions` — and no `get_info` to carry one.**
  - Every client session that meets this enrolment meets a bare, wrong tool list claim with no stop rule.
  - Fix: conditional on gap 1's wrapper route — set the §1 draft string (1,310 chars; first line 208) in the wrapper's `get_info`. On the reclassification route, this gap closes with the enrolment itself.
- **4. The specs' provenance stamp is stale against the repo.**
  - Both specs stamp `sourceCommit` `01da786`; the repo's `main` tip is `5295235` (a dependency cure over `01da786`).
  - The surface is unchanged by that commit, so the doc's findings are unaffected — but a reader verifying the specs against the tree will find the mismatch before they find this note.
  - Fix: regenerate or re-stamp the specs in the same act that settles gap 1.
- **Everything else probed needs no work:**
  - The HTTP service itself — its listener separation, its `WRONG_LISTENER` / `NO_SUCH_VERB` refusals, and its JSON success/error bodies are coherent as designed, and are not MCP gaps.
  - The absence of completions, prompts, resources, and structured MCP output — all consequences of gap 1, none independently actionable.
