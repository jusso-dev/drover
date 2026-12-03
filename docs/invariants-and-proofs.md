# Drover — Implicit Invariants, Counterexamples, and Formal Proofs

This document records the complete formal analysis of **Drover** (`src/Drover.Core`, `src/Drover.Cli`, `src/Drover.PowerShell`), audited against baseline commit `34da2fb` and verified by the shrinking property-based test suite in [`tests/Drover.Core.Tests/`](../tests/Drover.Core.Tests/).

- **Part 1** catalogues **38 implicit invariants** that were violated on baseline `34da2fb` (35 discovered by static/semantic audit + 3 additional edge cases caught by our shrinking property test suite), giving each invariant's formal predicate, minimal counterexample, failure mode, production fix, and guarding property test.
- **Part 2** provides **11 formal proofs** establishing correctness, soundness, termination, cryptographic binding, conservation, and algebraic equivalence of the core engine and its hot-path optimizations.

---

## Part 1 — Refuted Implicit Invariants & Minimal Counterexamples (38 Total — All Fixed)

| # | Subsystem | Implicit Invariant | Minimal Counterexample | Baseline Failure Mode | Fix & Guarding Property Test |
|---:|---|---|---|---|---|
| 1 | `DeterministicGuid` | Output conforms to RFC 4122 UUIDv5 (big-endian version nibble `5`, variant `10xx`) | `"test"` | Set version/variant bits on little-endian `Guid(byte[])` layout; byte-swapped into wrong positions | `Guid(bytes, bigEndian: true)` in `SentinelWorkspaceTarget.cs` · `Inv01_DeterministicGuidConformsToRfc4122V5BigEndian` |
| 2 | `ReconciliationEngine` | Signed plan round-trips `ValidationReport.Issues` intact | Plan with 1 warning saved & reloaded | `ValidationReport.Issues` was get-only, so deserialization silently dropped all findings | Made `Issues` settable in `ManifestAndResults.cs` · `Inv02_03_04` |
| 3 | `ReconciliationEngine` | Signed plan SHA-256 / HMAC binds `BundleName` and `WorkspaceKey` | Tamper `BundleName` in JSON artifact | Digest only hashed `Plan`; modifying `BundleName` or `WorkspaceKey` verified OK | Hash `"{BundleName}\|{WorkspaceKey}\|{Plan}"` in `ReconciliationEngine.cs` · `Inv02_03_04` |
| 4 | `ReconciliationEngine` | Offline signed plan (`WorkspaceKey = null`) cannot apply to a live target | `SaveSignedPlan(..., workspaceKey: null)` loaded with `expectedWorkspaceKey: "sub/rg/ws"` | Guard skipped check when `artifact.WorkspaceKey` was null/empty | Reject null/empty `artifact.WorkspaceKey` whenever `expectedWorkspaceKey` is non-empty · `Inv02_03_04` |
| 5 | `ThreatIntelIndicator` | `ResolveStixId()` always yields a valid STIX 2.1 `indicator--<UUID>` | `Id = "indicator--not-a-guid"` or `"  indicator--<uuid>  "` | Accepted arbitrary non-UUID suffix after `"indicator--"` and failed to trim whitespace | Trim + strict `Guid.TryParse(trimmed[11..])` in `ContentModels.cs` · `Inv05` |
| 6 | `DroverInternal` / STIX | TLP extraction handles both TLP 1.0 and TLP 2.0 markings and chooses the most restrictive level independent of order | `[TLP:CLEAR, TLP:RED]` vs `[TLP:RED, TLP:CLEAR]` | Ignored TLP 1.0 UUIDs and returned first match instead of lattice supremum | Added TLP 1.0 + 2.0 rank map choosing $\max(\text{rank})$ in `InternalHelpers.cs` · `Inv06` |
| 7 | `HtmlReportRenderer` | `RedactThreatIntel=true` never leaks sensitive IOC names/values in the validation issues section | `TLP:RED` indicator triggering `DR-TI-001` | Redacted table rows only; emitted raw indicator name & message in `<ul class="issue-list">` | Redact `ThreatIntel` issue name & message in `WriteIssues` · `Inv07_08_09_10` / `Bug30` |
| 8 | `HtmlReportRenderer` | Validation report matches issues to redacted `ThreatIntel` rows | `TLP:AMBER+STRICT` indicator with `DR-TI-003` | Looked up issues using post-redaction display name `"[REDACTED ...]"` instead of raw name | Lookup issues by `rawName` before redacting display text · `Inv07_08_09_10` |
| 9 | `HtmlReportRenderer` | `RenderValidationReport` renders `ContentHubSolutions` counted in `totalAssets` | Bundle with 1 Content Hub solution | Included Content Hub in `totalAssets` counter but omitted table rows | Emit `ContentHub` rows in `RenderValidationReport` · `Inv07_08_09_10` |
| 10 | `HtmlReportRenderer` | CLI/PowerShell copy-paste commands quote manifest paths containing spaces or quotes | `manifestLabel = "my dir/drover's.yaml"` | Interpolated path unquoted, enabling argument splitting / injection | `QuotePosix` + `QuotePowerShell` on all footer commands · `Inv07_08_09_10` / `Bug17` |
| 11 | `AzureDevOpsReporter` | `RenderPlanMarkdown` accounts for `Replace` and `Delete` operations | Plan with 1 `Replace` and 1 `Delete` | Summary header omitted `Replace`/`Delete` counts and rendered unknown symbol | Explicit `Replace` & `Delete` counts and badges · `Inv11_12` |
| 12 | `AzureDevOpsOidcTokenProvider` | OIDC token request appends query parameters cleanly whether or not `OidcRequestUri` already has `?` | `OidcRequestUri = "https://ado/oidc?foo=bar"` | Unconditionally appended `?api-version=...`, producing double `?` | Choose `&` when URI contains `?`, else `?` · `Inv11_12` |
| 13 | `SigmaConditionCompiler` | `0 of them` / `0 of sel*` compiles to negated disjunction `not((...))` | `condition: 0 of them` | Treated `0` as unsupported quantifier and threw | Implemented `quant == "0"` as `not((...))` · `Inv13_to_20` |
| 14 | `SigmaToSentinelConverter` | `base64offset\|all` requires ALL source values (each matching ANY of its 3 offset encodings) | `CommandLine\|base64offset\|all: ['alpha', 'bravo']` | Flattened all offset variants into a single `and` list, making match impossible | Grouped per source value `(o1 or o2 or o3) and (...)` · `Inv13_to_20` |
| 15 | `SigmaToSentinelConverter` | `windash\|all` requires ALL flags (each matching ANY of its 5 dash variants) | `CommandLine\|windash\|all: ['-enc', '-nop']` | Flattened all 10 variants into `and`, requiring `-enc` AND `/enc` simultaneously | Grouped per source flag in `CompileExpandedGroups` · `Inv13_to_20` |
| 16 | `SigmaToSentinelConverter` | Unsanitized `title`/`id` newlines cannot break out of KQL `//` header comments | `title: "Safe\n\| union Evil"` | Emitted raw `\n` inside `// Converted from...`, injecting KQL pipe operators | `StripLineBreaks` applied to title and id headers · `Inv13_to_20` |
| 17 | `SigmaToSentinelConverter` | Even number of backslashes before `*` (`\\*`) is an UNESCAPED wildcard | `foo\\*` | Checked only `s[i-1] == '\\'`, misclassifying `\\*` as escaped | Added `IsEscapedAt` parity counter + `\\` pair skipping in `ContainsUnescapedWildcard` · `Inv13_to_20` |
| 18 | `SigmaToSentinelConverter` | `base64\|startswith` / `base64\|endswith` preserves explicit anchor modifier | `CommandLine\|base64\|startswith: 'hello'` | Unconditionally OR'd `Mod.Contains`, overriding `StartsWith`/`EndsWith` | Only default to `Mod.Contains` when neither `StartsWith` nor `EndsWith` is set · `Inv13_to_20` |
| 19 | `SigmaToSentinelConverter` | YAML list `condition: [a, b]` compiles to `(a) or (b)` | `condition: [a, b]` | Called `.ToString()` on `List<object?>`, producing `"System.Collections.Generic.List..."` | Added `GetConditionString` joining list items with `" or "` · `Inv13_to_20` |
| 20 | `SigmaToSentinelConverter` | Arbitrarily large Sigma `timeframe` clamps to `P14D` without overflow | `timeframe: 999999999d` | `TimeSpan.FromDays(n)` threw `OverflowException` before clamping | Pre-clamp raw integer `n` before constructing `TimeSpan` · `Inv13_to_20` |
| 21 | `YaraParser` | Forward slash inside regex character class `[/]` does not terminate regex literal | `$r = /foo[/]bar/i` | Scanner stopped at `/` inside `[/]`, truncating regex and corrupting rest of rule | Character-class-aware `SkipDelimited(..., regexClassAware: true)` · `Inv21_to_25` |
| 22 | `YaraParser` | Hex escape `\xNN` inside YARA text string decodes to byte `0xNN` | `$s = "\x41\x42\x43"` | Left literal `x41` unparsed | Added `\xNN` hex escape decoding in `UnescapeYaraString` · `Inv21_to_25` |
| 23 | `YaraToSentinelConverter` | `0 of them` compiles to `not((...))`; `all of them` fails closed if any binary hex string was omitted | `condition: all of them` with `$h = { 00 01 02 03 }` | `0 of them` threw; `all of them` silently dropped binary hex requirement | Support `0 of ...`; reject `all of ...` when any matched identifier is in `hexSkipped` · `Inv21_to_25` |
| 24 | `YaraToSentinelConverter` | `N of them` deduplicates by string identifier, not predicate text | `$a = "same" $b = "same" condition: 2 of them` | Deduplicated matched predicates by value string, collapsing 2 distinct identifiers into 1 | Track `seenIds` by YARA string identifier in `ExpandYaraQuantifier` · `Inv21_to_25` |
| 25 | `YaraToSentinelConverter` | DefenderXDR mode handles `SHA1` hashes consistently in `where` and `HashAlgorithm` | `meta: sha1 = "<40-hex>"` | `HashAlgorithm` `case(...)` omitted `SHA1` branch | Added `isnotempty(SHA1), 'SHA1'` to `HashAlgorithm` `case` · `Inv21_to_25` |
| 26 | `ThreatIntelParser` | STIX pattern values escape `\` and `'` per STIX 2.1 grammar | `a'b\c` with `filename` hint | Emitted unescaped `'`/`\` breaking STIX pattern syntax | `EscapeStix` escapes `\` -> `\\`, `'` -> `\'` · `Inv26_to_30` |
| 27 | `ThreatIntelParser` | Strict CIDR validates prefix length $\in [0, 32]$ (IPv4) / $[0, 128]$ (IPv6); strict IP rejects octal leading zeros and IPv6 `%scope` | `1.2.3.4/99`, `01.2.3.4`, `fe80::1%eth0` | Accepted invalid prefixes/octal octets/`%` zone indices | `TryParseStrictCidr` & `TryClassifyStrictIp` enforce exact RFC bounds · `Inv26_to_30` |
| 28 | `ThreatIntelParser` | Deduplication preserves `Revoked = true` regardless of input order | `[active(x), revoked(x)]` vs `[revoked(x), active(x)]` | First-wins kept `Revoked = false` when revocation appeared second | Propagate `if (item.Revoked) first.Revoked = true` in both sequential and sharded dedup · `Inv26_to_30` |
| 29 | `ThreatIntelParser` | CSV `ValidUntil` defaults to `ValidFrom + DefaultValidDays`, and CSV supports bare `\r` line endings | `indicator,type,valid_from\r1.2.3.4,ipv4,2024-06-01T00:00:00Z\r` | Computed `ValidUntil` from `DateTimeOffset.UtcNow` and failed on bare `\r` | Derive `ValidUntil` from `vf`; handle `\r`, `\n`, `\r\n` in `ReadCsvRow` · `Inv26_to_30` |
| 30 | `ContentLoaders` | YAML `eventGroupingAggregationKind` round-trips, `ResolveArmNode` terminates on cyclic variables, workbook `Tags` & case-insensitive Watchlist rows preserved | Cyclic `[variables('a')] <-> [variables('b')]` | Infinite recursion `StackOverflowException` on cyclic ARM vars; dropped `eventGroupingAggregationKind` and workbook `Tags` | Bounded `depth < 16` in `ResolveArmNode`; preserved `EventGroupingAggregationKind`, `Workbook.Tags`, CI dicts · `Inv31_to_35` |
| 31 | `SentinelRestClient` | RBAC preflight evaluates `actions \ notActions` per role grant, then unions across roles | Role 1: `* \ alertRules/write`, Role 2: `alertRules/write` | Merged all `notActions` globally, falsely denying an action granted by Role 2 | Evaluate `g.Actions.Any(...) && !g.NotActions.Any(...)` per grant in `CheckRbacPermissionsAsync` · `Inv31_to_35` |
| 32 | `SentinelRestClient` | Endpoint SSRF guard enforces scheme + host + port; LRO polling handles 401 token refresh; `TestQueryAsync` does not append `\| take 1` after `\| render` | `http://management.azure.com:8443/...`, `SecurityEvent \| render timechart` | Checked host only (missing scheme/port); LRO failed on 401; `\| render ... \| take 1` syntax error | `EnsureAllowedEndpoint` checks scheme+host+port; LRO refreshes on 401; `TailTakeOrRenderRegex` · `Bug13` / `Bug26` |
| 33 | `ReconciliationEngine` | `DiffWorkbook` detects non-hidden tag drift (ignoring `hidden-*`); `DiffWatchlist` returns `Unchanged` for 0-item matching metadata | Workbook tag `env: prod -> dev`; Watchlist with 0 items & matching metadata | `DiffWorkbook` ignored `Tags`; `DiffWatchlist` always returned `Update` | Direct tag diff ignoring `hidden-*`; metadata equality check in `DiffWatchlist` · `Inv31_to_35` |
| 34 | `BundleOrchestrator` | Partial-failure deploys never record failed new resources in state; emptied TI feeds revoke all prior patterns; TI checkpoints validate `ContentHash` | Failed upsert of brand-new rule; TI feed emptied from 2 -> 0 items | Recorded failed new rules in state; skipped revocation when feed emptied; resumed stale checkpoint | Filter `failedUpserts` / `failedDeletes` in `BuildUpdatedState`; iterate `state.ThreatIntelFeeds` for revocations; hash-bind checkpoints · `Inv31_to_35` |
| 35 | `ContentHubService` | Leading-only `[[` unescape; strict single-quoted literal parser; balanced outer parens for `toLower`/`toUpper`/`concat` | `"[toLower('a'), toLower('b')]"` | Regex `^toLower\((.+)\)$` matched across outer parens in multi-call expressions | Added `HasMatchingOuterParen`, `TryParseSingleQuotedLiteral`, leading-only `[[` unescape · `Bug28` |
| 36 | `AzureDevOpsReporter` | **Caught by shrinker (`Bug05`)**: `EscapeVsoValue` prevents raw `##vso[` injection inside property values (`sourcepath=...`) | `SourcePath = "##VSO["` | Escaped `]` and `;` but not `[`, emitting literal `##VSO[` in logissue header | Escape `[` -> `%5B` in `EscapeVsoValue` · `Bug05_8a8aa35_AdoVsoEscapingPreventsInjection` |
| 37 | `SigmaToSentinelConverter` | **Caught by property test (`Bug15`)**: Direct Sigma fast-path handles quoted YAML keys cleanly | `'qxp.zJZOj-2': '5'` | Left surrounding quotes `'...'` attached to `fkSpan` instead of delegating to `YamlDotNet` | Fall back to `YamlDotNet` whenever `selKey` or `fkSpan` begins with `'` or `"` · `Bug15` |
| 38 | `YaraParser` | **Caught by property tests (`Bug24`, `Inv21`)**: YARA section headers (`meta:`, `strings:`, `condition:`) work in single-line rules as well as multi-line rules | `rule R { strings: $a = "hi" condition: 0 of them }` | `FindSectionHeaders` only matched headers immediately after `\n`, silently dropping `condition:` | SIMD scan for `\" { / :` with whitespace token-boundary check + multi-entry `ParseMeta` · `Bug24` / `Inv21_to_25` |

---

## Part 2 — Formal Proofs of Core System Invariants

### Theorem 1 — RFC 4122 UUIDv5 Bit-Layout & Determinism (`DeterministicGuid.FromString`)

**Statement.** For every string $x \in \Sigma^*$ and fixed namespace UUID $N$ (in network/big-endian byte order $N_{\text{BE}} \in \{0,\dots,255\}^{16}$), let $g = \text{FromString}(x)$. Then:
1. *(Determinism)* $\text{FromString}(x) = \text{FromString}(x)$ across processes, architectures, and endianness.
2. *(Version 5)* In the canonical big-endian representation $b_0 \dots b_{15}$ of $g$, $(b_6 \gg 4) = 5$.
3. *(RFC 4122 Variant)* $(b_8 \gg 6) = 2$ (binary `10`).

**Proof.**
1. UTF-8 encoding $E: \Sigma^* \to \{0,\dots,255\}^*$ is a pure function; SHA-1 over $N_{\text{BE}} \parallel E(x)$ produces a deterministic 20-byte digest $h_0 \dots h_{19}$.
2. `DeterministicGuid.FromString` copies $h_0 \dots h_{15}$ into a 16-byte buffer $b$ and sets:
   $$b_6' = (b_6 \mathbin{\&} \texttt{0x0F}) \mathbin{|} \texttt{0x50}, \qquad b_8' = (b_8 \mathbin{\&} \texttt{0x3F}) \mathbin{|} \texttt{0x80}.$$
   Therefore $(b_6' \gg 4) = \texttt{0x5} = 5$ and $(b_8' \gg 6) = \texttt{0b10} = 2$.
3. Constructing `new Guid(b, bigEndian: true)` interprets $b_0 \dots b_{15}$ strictly in RFC 4122 network byte order (converting internal little-endian fields `_a, _b, _c` automatically on little-endian CPUs). Consequently, `g.TryWriteBytes(out, bigEndian: true)` recovers $b'$ identically, so `g.ToString("D")[14] == '5'` and `g.ToString("D")[19] ∈ {'8','9','a','b'}`. $\square$

---

### Theorem 2 — Soundness of the Linear KQL Fast Verifier (`KustoSchemaValidator.TryVerifySimpleLinearKql`)

**Statement.** Let $\mathcal{S}$ be a workspace schema cache, $E$ a set of entity mappings, and $q \in \Sigma^*$ a KQL query. Define the reference oracle $\text{RefValid}(q, \mathcal{S}, E)$ to hold iff `KustoCode.ParseAndAnalyze(q, BuildGlobalState(S))` yields zero syntax diagnostics, zero semantic diagnostics, zero numeric-vs-string `==`/`!=` mismatches, zero RE2 errors, zero `search *` warnings, and all `EntityMappings` column names appear in the output `TableSymbol`. Then:
$$\text{TryVerifySimpleLinearKql}(q, \mathcal{S}, E) = \text{true} \implies \text{RefValid}(q, \mathcal{S}, E).$$

**Proof.** By structural induction on the grammar $G_{\text{fast}}$ recognized by `TryVerifySimpleLinearKql`:
1. **Base (Table Head):** `TryVerifySimpleLinearKql` consumes optional whitespace/`//` comments and a single non-reserved identifier $T$. If $\mathcal{S} \neq \emptyset$, it requires $T \in \text{Tables}(\mathcal{S})$ (exact ordinal match, matching KQL case-sensitive table resolution) and initializes the visible column set $V_0 = \text{Cols}_{\mathcal{S}}(T)$ (`projCount = -1`). Because `search` is rejected by `IsReservedHead`, no `search *` can be accepted.
2. **Inductive Step (Pipeline Stages):** Each subsequent stage begins with `|` followed by an operator in $\{\texttt{where}, \texttt{project}, \texttt{take}, \texttt{limit}\}$:
   - `| where B`: `ParseBoolExpr` accepts only boolean combinations (`and`, `or`, `not(...)`, parentheses) of atoms over identifiers $c \in V_k$:
     - `isempty(c)` / `isnotempty(c)`: valid for any scalar column $c \in V_k$.
     - $c \mathbin{\text{op}} \ell$: string operators (`contains`, `has`, `startswith`, `endswith`, `=~`, `!~`, and `_cs` variants) require $\text{kind}(c) = \text{String}$ and $\ell$ a well-terminated string literal (never `matches regex`, so RE2 check is vacuously satisfied). Equality `==`/`!=` rejects $(\text{Numeric}, \text{String})$ and $(\text{String}, \text{Numeric})$ pairs. Ordering `<, <=, >, >=` requires $\text{kind}(c) = \text{kind}(\ell)$. `in`/`in~` verifies every list literal has compatible type with $c$.
     - Output schema is invariant: $V_{k+1} = V_k$.
   - `| project c_1, ..., c_m`: requires $1 \le m \le 32$, each $c_j \in V_k$ without `=` assignment (no computed/renamed columns), updating $V_{k+1} = \{c_1, \dots, c_m\}$.
   - `| take N` / `| limit N`: requires an integer literal $N$; $V_{k+1} = V_k$.
3. **Termination & Entity Mappings:** The loop exits iff `i >= s.Length` (no trailing garbage). If $\mathcal{S} \neq \emptyset$ and $E \neq \emptyset$, every non-blank `fm.ColumnName` is verified to lie in $V_{\text{final}}$ (case-insensitive, matching `ValidateKqlWithSchema`).
4. **Fail-Closed Delegation:** On any token, operator, column, or type outside $G_{\text{fast}}$, `TryVerifySimpleLinearKql` returns `false`, and `ValidateKqlWithSchema` delegates unconditionally to `KustoCode.ParseAndAnalyze`.

Thus $L(G_{\text{fast}}) \subseteq \{q : \text{RefValid}(q, \mathcal{S}, E)\}$, establishing 100% soundness (zero false negatives). Verified differentially against `KustoCode.ParseAndAnalyze` on 150 randomized queries in `Equiv01_KqlFastPathIsSoundSubsetOfKustoLanguage`. $\square$

---

### Theorem 3 — Base64 3-Alignment Containment (`SigmaToSentinelConverter.EncodeBase64Offsets`)

**Statement.** Let $B \in \{0,\dots,255\}^m$ be any UTF-8 byte sequence ($m \ge 3$) and let $P \in \{0,\dots,255\}^p$, $S \in \{0,\dots,255\}^s$ be arbitrary prefix and suffix byte sequences. Let $O(B) = \text{EncodeBase64Offsets}(B)$. Then there exists $u \in O(B)$ such that $u$ is a contiguous substring of $\text{Base64}(P \parallel B \parallel S)$.

**Proof.** Base64 maps every 3-byte quantum $(x_{3j}, x_{3j+1}, x_{3j+2})$ independently to 4 Base64 characters $(c_{4j}, c_{4j+1}, c_{4j+2}, c_{4j+3})$, where:
- $c_{4j}$ depends solely on bits $[7..2]$ of $x_{3j}$;
- $c_{4j+1}$ depends on bits $[1..0]$ of $x_{3j}$ and $[7..4]$ of $x_{3j+1}$;
- $c_{4j+2}$ depends on bits $[3..0]$ of $x_{3j+1}$ and $[7..6]$ of $x_{3j+2}$;
- $c_{4j+3}$ depends solely on bits $[5..0]$ of $x_{3j+2}$.

Let $r = p \bmod 3 \in \{0, 1, 2\}$ be the alignment of $B$ inside $M = P \parallel B \parallel S$. Consider the $r$-th entry of `EncodeBase64Offsets(B)`, formed from $A_r = 0^r \parallel B$ of length $L = r + m$:
- **Leading boundary:** The first $\text{start}(r)$ Base64 characters of $\text{Base64}(A_r)$ depend on the unknown prefix bytes $P$:
  - $r = 0$: $\text{start}(0) = 0$ characters depend on $P$.
  - $r = 1$: $c_0, c_1$ depend on $0^1$ (which stands for the last byte of $P$); starting at $c_2$, all bits come strictly from $B$ ($\text{start}(1) = 2$).
  - $r = 2$: $c_0, c_1, c_2$ depend on $0^2$; starting at $c_3$, all bits come strictly from $B$ ($\text{start}(2) = 3$).
- **Trailing boundary:** Let $q = L \bmod 3$. The trailing characters of $\text{Base64}(A_r)$ that depend on padding or the unknown suffix $S$ are:
  - $q = 0$: $0$ characters (exact quantum boundary).
  - $q = 1$: last 3 characters (`c_1` mixes $B$'s last 2 bits with $S$'s first byte, plus `==`).
  - $q = 2$: last 2 characters (`c_2` mixes $B$'s last 4 bits with $S$'s first byte, plus `=`).

Every character in the slice $u_r = \text{Base64}(A_r)[\text{start}(r) .. |\text{Base64}(A_r)| - \text{trim}(q)]$ is determined **exclusively** by the bits of $B$ at the exact same bit-offsets as in $\text{Base64}(P \parallel B \parallel S)$ starting at index $4\lfloor p/3 \rfloor + \text{start}(r)$. Therefore $u_r$ appears verbatim as a contiguous substring of $\text{Base64}(P \parallel B \parallel S)$. Verified by `Bug22_e01b2cf` over 80 randomized `(P, B, S)` triples. $\square$

---

### Theorem 4 — Termination & Structural Correctness of Condition ASTs and ARM Evaluation

**Statement.**
1. `SigmaConditionCompiler.Compile` and `YaraToSentinelConverter.CompileConditionAst` terminate on all inputs of length $n$ in $O(n)$ parser steps.
2. `ContentHubService.EvaluateArmString` and `ContentLoaders.ResolveArmNode` terminate on all inputs, including cyclic `[variables('a')] <-> [variables('b')]` definitions.

**Proof.**
1. Tokenization advances index `i` strictly monotonically ($i_{k+1} \ge i_k + 1$) and appends a unique sentinel `Eof`. In recursive-descent parsing (`ParseOr -> ParseAnd -> ParseUnary -> ParsePrimary`), every recursive call either strictly lowers precedence level (4 finite levels) or consumes at least one non-`Eof` token (`or`, `and`, `not`, `(`) before re-entering `ParseOr`/`ParseUnary`. Since token count $T \le n + 1$ is finite, recursion terminates in $\le 4(T + 1)$ calls.
2. In `TryEvalInner(..., depth)` and `ResolveArmNode(..., depth)`, define the non-negative integer variant $V(d) = 16 - d$. Every recursive call increments $d \mapsto d + 1$, strictly decreasing $V$, and `depth >= 16` (or `depth > 16`) returns immediately. Hence total recursion depth is bounded by $\le 17$ even under arbitrary reference cycles (verified in `Inv31_to_35`). $\square$

---

### Theorem 5 — RE2 Scanner Escape-Parity & Character-Class Invariant (`CheckRe2Compatibility`)

**Statement.** During the single-pass scan of regex pattern $P$ in `KustoSchemaValidator.CheckRe2Compatibility`, at index $i$:
1. `inClass == true` iff $i$ lies inside an unescaped `[...]` character class (correctly handling POSIX/RE2 leading `]` as in `[]a]` and `[^]a]`).
2. Backreferences `\1`–`\9` are flagged iff outside a character class and preceded by an odd number of backslashes.
3. Lookarounds `(?=`, `(?!`, `(?<=`, `(?<!`, atomic/conditional groups `(?>`, `(?(`, and possessive quantifiers `*+`, `++`, `?+`, `}+` are flagged iff unescaped and outside a character class.

**Proof.** Maintain the loop invariant $\mathcal{I}(i)$: `inClass` equals the exact character-class nesting state of $P[0..i-1]$ under RE2 lexical rules, and $P[i]$ is not the second character of an escape sequence `\c`.
- Initially $i = 0$, `inClass = false`, so $\mathcal{I}(0)$ holds.
- If $P[i] = \texttt{'\\'}$: the loop inspects $P[i+1]$ (flagging `\1`–`\9` iff `!inClass`) and increments $i$ past $P[i+1]$ via `++i`, skipping the escaped character as a single atomic unit; hence `\\` skips the second `\`, so even runs of `\` preserve `!inClass` and leave the following metacharacter unescaped, while odd runs escape it. $\mathcal{I}$ is preserved.
- If `inClass`: only an unescaped `]` exits the class (`inClass = false`).
- If `!inClass` and $P[i] = \texttt{'['}$: sets `inClass = true`, optionally advances past leading `^`, and optionally advances past a literal leading `]` (which RE2 treats as a member of the class rather than its terminator). $\mathcal{I}$ is preserved.
- Every step strictly advances $i$, so the scan terminates in $O(|P|)$ time. $\square$

---

### Theorem 6 — Reconciliation Idempotency (`DiffAnalyticRule(Parse(Build(r)), r) = Unchanged`)

**Statement.** For any valid `AnalyticRuleDefinition` $r$ whose fields are representable in ARM JSON (canonical kind, severity, normalized durations, tactics, techniques), let $p = \text{BuildAnalyticRulePayload}(r)$ with `p["name"] = r.ResolveRuleId()` and $r' = \text{ParseAnalyticRuleFromArm}(p)$. Then:
$$\text{DiffAnalyticRule}(r', r).\text{Operation} = \text{PlanOperation.Unchanged}.$$

**Proof.** Every field compared by `DiffAnalyticRule` is invariant under $\text{Parse} \circ \text{Build}$ modulo the equivalence relations used by `DiffAnalyticRule`:
- `Kind`: `Build` emits `r.Kind` (default `"Scheduled"`); `Parse` normalizes identically.
- `DisplayName`, `Description`, `Query`: compared via `NormEqual` (trimmed, `\r\n` $\equiv$ `\n`).
- `Severity`: both `Build` and `DiffAnalyticRule` apply the idempotent function `NormalizeSeverity` ($f(f(s)) = f(s)$).
- `QueryFrequency`, `QueryPeriod`, `TriggerOperator`, `SuppressionDuration`, `EventGroupingAggregationKind`: compared via `OrDefEqual` with the exact defaults emitted by `Build`.
- `Tactics`, `CustomDetails`, `EntityMappings`: compared as case-insensitive sets/maps, invariant to JSON property/array reordering.
- `Techniques` / `SubTechniques`: `Build` splits via `SplitTechniques`, emitting parent techniques in `techniques` and dotted children in `subTechniques`. `DiffAnalyticRule` applies the same `SplitTechniques` to both sides and treats Sentinel-dropped `subTechniques` or out-of-range (`> T1665`) techniques as equivalent.
- `MSIC` rules: `Build` omits Scheduled-only fields (`query`, `severity`, `queryFrequency`, `queryPeriod`), and `DiffAnalyticRule` skips Scheduled-only comparisons when `isMsic == true`.

Verified over 60 randomized analytic rules in `Bug27` and `Bug38`. $\square$

---

### Theorem 7 — Azure RBAC Per-Role Union Monotonicity (`CheckRbacPermissionsAsync`)

**Statement.** Under Azure ARM authorization semantics, a principal holding a set of role permission grants $G = \{(A_k, N_k)\}_{k=1}^m$ (where $A_k$ are wildcard `actions` and $N_k$ are wildcard `notActions`) is permitted action $a$ iff:
$$\text{Allowed}(G, a) \iff \exists k \in \{1,\dots,m\}:\; \Big(\exists p \in A_k: \text{Match}(p, a)\Big) \land \Big(\forall q \in N_k: \neg\text{Match}(q, a)\Big).$$
Moreover, $\text{Allowed}$ is monotone under adding role grants: $G_1 \subseteq G_2 \implies \forall a,\; \text{Allowed}(G_1, a) \implies \text{Allowed}(G_2, a)$.

**Proof.** `CheckRbacPermissionsAsync` computes `roleGrants.Any(g => g.Actions.Any(p => MatchesArmWildcard(p, a)) && !g.NotActions.Any(p => MatchesArmWildcard(p, a)))`, which is a direct literal translation of the existential formula above. Since adding a new grant $(A_{m+1}, N_{m+1})$ can only turn an existential disjunction from `false` to `true` (never `true` to `false`), adding a role with a broad `notActions` entry can never revoke a permission granted by another role (refuting the baseline global-`notActions` bug, verified in `Inv31_to_35`). $\square$

---

### Theorem 8 — TLP Sensitivity Lattice & HTML Redaction Non-Interference

**Statement.**
1. *(Lattice Supremum)* Define the total order $\text{TLP:CLEAR} \prec \text{TLP:GREEN} \prec \text{TLP:AMBER} \prec \text{TLP:AMBER+STRICT} \prec \text{TLP:RED}$ with ranks $0 < 1 < 2 < 3 < 4$. For any non-empty multiset of STIX TLP 1.0/2.0 marking refs $M$, `ResolveTlpFromMarkings(M)` computes $\bigvee_{m \in M} \text{level}(m)$, which is associative, commutative, and idempotent.
2. *(Non-Interference)* For any two bundles $B_1, B_2$ that differ **only** in:
   - the `Name`, `RawValue`, `Pattern`, and corresponding `ThreatIntel` `ValidationIssue.Message` of indicators with `IsSensitiveTlp(ti.TlpLevel) == true` (when `RedactThreatIntel = true`), and/or
   - the `Query` strings of analytic rules, hunting queries, and parsers (when `RedactKql = true`),
   the rendered HTML outputs satisfy $\text{RenderValidationReport}(B_1, R_1, o) = \text{RenderValidationReport}(B_2, R_2, o)$ (modulo non-sensitive metadata). In particular, no high-confidentiality secret string can appear anywhere in the HTML output (rows, `data-search`, `<pre><code>`, or `<ul class="issue-list">`).

**Proof.**
1. `ResolveTlpFromMarkings` folds `max` over integer ranks $r \in \{0,1,2,3,4\}$ via `hit.Rank > bestRank`. Since $(\{0,1,2,3,4\}, \max)$ is a finite join-semilattice, the result depends only on the underlying set of recognized markings, never their order or multiplicity (verified in `Inv06`).
2. When `RedactThreatIntel = true`, every sensitive indicator's table row replaces `displayName` with `"[REDACTED — {TlpLevel}] ({IndicatorKind})"`, `codeSnippet` with `"[REDACTED STIX pattern — {TlpLevel}]"`, and any matched issue message with `"[REDACTED sensitive indicator finding ({Code})]"`. Likewise `WriteIssues` replaces both `issue.ResourceName` and `issue.Message` for every `ThreatIntel` issue matching `sensitiveTi`. When `RedactKql = true`, every KQL snippet is replaced by the constant `"// [REDACTED KQL payload]"`. Because no code path reads the redacted fields into any other output slot, the HTML output is functionally independent of the redacted secrets (verified in `Bug30` and `Inv07_08_09_10`). $\square$

---

### Theorem 9 — Signed Plan Cryptographic Binding (`CreateSignedPlan` / `LoadAndVerifySignedPlan`)

**Statement.** Under collision resistance of SHA-256 and EUF-CMA security of HMAC-SHA256 with key $K$:
1. Any modification to `BundleName`, `WorkspaceKey`, or any serialized field of `Plan` (including `Validation.Issues`) is detected with overwhelming probability ($1 - 2^{-256}$).
2. Both digest and HMAC comparisons execute in constant time (`CryptographicOperations.FixedTimeEquals`), preventing timing side-channels.
3. No offline/unbound plan (`WorkspaceKey = null`) can be accepted when a live `expectedWorkspaceKey` is supplied.

**Proof.** `CreateSignedPlan` computes $d = \text{SHA256}(B \parallel \text{"|"} \parallel W \parallel \text{"|"} \parallel \text{JSON}(P))$ and, when $K$ is present, $\sigma = \text{HMAC-SHA256}_K(W \parallel \text{"|"} \parallel d)$. `LoadAndVerifySignedPlan` recomputes $d'$ from the deserialized $(B', W', P')$, verifies $\text{FixedTimeEquals}(d', d)$ and (if $K$ or $\sigma$ is present) $\text{FixedTimeEquals}(\text{HMAC}_K(W' \parallel \text{"|"} \parallel d'), \sigma)$, and finally rejects if `expectedWorkspaceKey` is non-empty and either $W'$ is null/whitespace or $W' \not\equiv_{\text{ci}} \text{expectedWorkspaceKey}$. (Verified in `Inv02_03_04`.) $\square$

---

### Theorem 10 — Accounting & Partition Conservation Laws

**Statement.**
1. *(JUnit Conservation)* For every bundle $B$ and validation report $R$, letting $C$ be the `<testcase>` elements of `BuildJUnitXml(B, R)`:
   $$\text{root.@tests} = \text{suite.@tests} = |C|, \qquad \text{root.@failures} = \text{suite.@failures} = |\{c \in C : \text{hasFailure}(c)\}|,$$
   and $R.\text{ErrorCount} > 0 \implies \text{root.@failures} \ge 1$.
2. *(TI Batch Partition Conservation)* For $N$ indicators uploaded via `UploadThreatIntelIndicatorsAsync`, the sequence of HTTP batches $b_0, \dots, b_{k-1}$ satisfies $k = \lceil N / 100 \rceil$, $\forall j:\; 1 \le |b_j| \le 100$, and $\sum_{j=0}^{k-1} |b_j| = N$.
3. *(Revocation Join-Semilattice Dominance)* For any sequence of indicators $I$ grouped by case-insensitive `Pattern`, in both `Deduplicate(I)` and parallel sharded `ParseCsvFastAndDedup`, the unique output indicator $o_p$ for pattern class $[p]$ satisfies:
   $$o_p.\text{Revoked} = \bigvee_{x \in [p]} x.\text{Revoked}.$$

**Proof.**
1. Every bundle asset adds one `<testcase>` and marks its key in `matched`; the final loop emits a `<testcase>` for every unmatched key in `issuesByKey`. Thus every error issue in $R$ attaches a `<failure>` to at least one `<testcase>`. Both `<testsuite>` and `<testsuites>` read the exact same `cases.Count` and `fails` variables (verified in `Bug03` and `Bug06`).
2. Loop bounds `start = b * 100`, `count = min(100, N - start)` for $b \in [0, \lceil N/100 \rceil - 1]$ partition $\{0,\dots,N-1\}$ into disjoint contiguous intervals of size $\le 100$ whose lengths telescope to $N$ (verified in `Bug10`).
3. Both sequential `Deduplicate` and parallel `DedupShard` process chunk/index pairs in strict ascending document order $(c, \text{li})$ within each hash shard $s = h(p) \bmod S$. Because equal patterns under `OrdinalIgnoreCase` share identical hash $h(p)$ (Theorem 11), all members of $[p]$ land in the same shard $s$; the first occurrence is retained, and every subsequent occurrence $x \in [p]$ executes `if (x.Revoked) first.Revoked = true`, which computes the logical OR $\bigvee_{x \in [p]} x.\text{Revoked}$ (verified in `Inv26_to_30` and `Equiv04`). $\square$

---

### Theorem 11 — Hash/Equality Congruence & FNV-1a Prefix Homomorphism (`FastAsciiIgnoreCaseComparer`)

**Statement.** Let $C = \texttt{FastAsciiIgnoreCaseComparer.Instance}$. Then:
1. *(Congruence)* For all UTF-16 strings $x, y$: $C.\text{Equals}(x, y) \implies C.\text{GetHashCode}(x) = C.\text{GetHashCode}(y)$.
2. *(Span Equivalence)* For all strings $x$: $C.\text{GetHashCode}(x) = C.\text{GetHashCode}(x.\text{AsSpan}())$.
3. *(Streaming Prefix Homomorphism)* For any ASCII STIX prefix $P$ with precomputed FNV-1a state $s_P = \text{FNV}(\text{offset}, \text{lower}(P))$ and any value string $v$, letting $F = P \parallel v \parallel \texttt{"']"}$:
   $$\text{HashWithPrefix}(s_P, v, F) = \text{Hash}(F).$$

**Proof.**
1. Let $x, y$ satisfy `string.Equals(x, y, StringComparison.OrdinalIgnoreCase)`. Case split on whether $x$ contains a non-ASCII code unit ($c > 127$):
   - *Case 1 (Pure ASCII):* Under .NET `OrdinalIgnoreCase`, ASCII letters `'A'`..`'Z'` map bijectively onto `'a'`..`'z'` via `c | 32u`, and no ASCII code unit ($c \le 127$) compares equal to any non-ASCII code unit ($c > 127$) under .NET's `OrdinalIgnoreCase` simple casing table (`TextInfo.ToUpperInvariant` preserves ASCII/non-ASCII partitioning). Thus $x$ is pure ASCII iff $y$ is pure ASCII, and $\forall i,\; \text{lower}_{\text{ASCII}}(x_i) = \text{lower}_{\text{ASCII}}(y_i)$, yielding identical FNV-1a states.
   - *Case 2 (Contains non-ASCII):* Both $x$ and $y$ hit the `c > 127` branch and return `string.GetHashCode(s, StringComparison.OrdinalIgnoreCase)`, which is congruent with `OrdinalIgnoreCase` by BCL contract.
2. `GetHashCode(string)` delegates directly to `Hash(obj.AsSpan())`, identically to `GetHashCode(ReadOnlySpan<char>)`.
3. FNV-1a is a left fold $h(u \parallel w) = \text{foldl}(f, h(u), w)$ with step $f(a, c) = (a \oplus \text{lower}(c)) \cdot 16777619 \bmod 2^{32}$. By associativity of left-fold over string concatenation, for pure-ASCII $v$:
   $$\text{Hash}(P \parallel v \parallel \texttt{"']"}) = \text{foldl}(f, \text{foldl}(f, \text{foldl}(f, 2166136261, P), v), \texttt{"']"}) = \text{HashWithPrefix}(s_P, v, F).$$
   If $v$ contains any code unit $c > 127$, `HashWithPrefix` immediately returns `StringComparer.OrdinalIgnoreCase.GetHashCode(F)`, which is identical to the `c > 127` fallback of `Hash(F)`.

Verified over 200 randomized ASCII + Unicode strings in `Equiv06_FastAsciiIgnoreCaseComparerCongruenceAndStreamingIdentity`. $\square$
