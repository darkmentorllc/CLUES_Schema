---
name: apk-clues-extract
description: "Extract vendor-specific GATT Service and Characteristic UUIDs from Android APK / XAPK files and emit a CLUES-formatted JSON (`CLUES_data_LLM_Android.json`) that conforms to `CLUES_schema.json`. Use when the user asks to 'scan APKs for UUIDs', 'extract Bluetooth UUIDs from Android apps', 'build CLUES data from APKs', or 'find GATT services in a folder of APKs'. Takes a path to either an individual APK/XAPK or a directory which it walks recursively. Pre-flights each APK with `aapt dump permissions` and skips any package that does not declare BLUETOOTH / BLUETOOTH_ADMIN / BLUETOOTH_SCAN / BLUETOOTH_CONNECT — never wastes time decompiling a non-BT app. Uses `jadx --no-res --no-debug-info` to decompile DEX and conditionally scans Xamarin/.NET assemblies with ILSpy, then deletes temp output after each file. Do NOT use for iOS apps, for non-(X)APK files (e.g. raw .dex outside an APK), or when the goal is to add UUIDs already known from public sources rather than discover them from an APK."
metadata:
  version: "1.0"
---

# APK CLUES UUID Extractor

## Shared GitHub browser gate

All agents using GitHub for this workflow must coordinate through `scripts/github_browser_gate.py` on the Mac. It maintains one persistent, account-independent lease and rolling request history in `~/.codex/state/github-browser-gate/`; never use a separate state directory or another account to evade a restriction. It counts each reserved top-level search and code-page navigation, including failed or cancelled attempts, across cooperating agents. It cannot see manual browser activity or GitHub’s background HTTP requests; these counts are our conservative budget, not GitHub’s remaining quota.

Before **each** GitHub code search, pagination, repository/file navigation, or direct GitHub page fetch, acquire a lease. For a search, provide the canonical target UUID and form (one lease for each permutation); for a file/page, use `--kind page`. Use `--timeout 0` to avoid blocking, do other offline work when the result says `wait`, and retry no earlier than `retry_at`. Proceed only on `status: acquired`; errors and timeouts fail closed. A lease is valid for 120 seconds, covers exactly one top-level navigation, and must be released immediately after the result is observed. A snapshot of the already-open page does not require another lease. Do not navigate after lease expiry; an abandoned lease imposes a cooldown.

```bash
python3 /Users/user/.codex/skills/apk-clues-extract/scripts/github_browser_gate.py acquire --owner shard-review --kind search --uuid 00001525-e513-11e5-9260-0002a5d5c51b --form dashed --timeout 0
python3 /Users/user/.codex/skills/apk-clues-extract/scripts/github_browser_gate.py release --token '<lease-token>' --outcome ok
python3 /Users/user/.codex/skills/apk-clues-extract/scripts/github_browser_gate.py status
```

Release with `--outcome limited` immediately on any GitHub 403/429 rate-limit or visible secondary-limit/abuse warning; stop all GitHub requests, notify the coordinator, and include `--retry-after` in seconds when a longer server-provided delay is available. If there is no valid lease, run `block --owner <reviewer> --retry-after <seconds>` instead. The shared gate starts with a 30-minute recovery cooldown, enforces at least 60 seconds between searches, at most five searches per rolling 10 minutes and 24 per hour, at least 15 seconds between all actions, and at most 20 total actions per rolling 10 minutes and 90 per hour. Subsequent rate-limit reports trigger at least 30 minutes, then exponentially longer cooloffs; never shorten a server-provided retry/reset time. Respect `x-ratelimit-reset` when exposed, converting it to a remaining delay. Do not automatically cycle accounts or retry through the warning. `status` reads only local state; it does not query GitHub’s quota.

GitHub documents 10 authenticated code-search **API** requests per minute, but does not publish a fixed equivalent for browser searches or all secondary limits. These tighter browser budgets are our safeguards, not a guarantee or a claim about GitHub’s web limits. After a permitted search finds matches, open and inspect relevant code under separate page leases; retain pending positive hits in the checkpoint rather than treating search counts as a completed review.

## Required continuation from extraction to review

By default, the first extraction pass produces **candidates**, not reviewed CLUES additions. Create the staging directory before running the examples below (for example, `mkdir -p /Users/user/Downloads/clues-run`). Write its output and per-APK observations to a run-specific staging directory outside shared CLUES data, then automatically begin the second-stage review as each batch finishes; do not wait for the user to request it or stop merely because extraction completed. Keep extracting other batches in parallel when safe. A request explicitly limited to first-pass or extraction-only work may override this default.

Review every new candidate and relevant observation, not only role/parent disagreements or UUIDs with unknown names. Group repeated SDK/profile observations, but check their exact APK and device context. Compare against *all* current CLUES datasets, including split Android files and web/human-verified files; an existing UUID is only a lead, not proof that a newly observed company, role, or parent matches. Trace the exact UUID through typed Bluetooth operations, review false positives and company attribution, and resolve parent bindings and conflicting roles with source evidence. Do not infer peripheral ownership from the host-app publisher or an SDK fingerprint alone. No candidate with an unknown company or unsupported Bluetooth role belongs in a merge-ready result. Keep ambiguous observations, exclusions, evidence and reasons in a durable external review artifact for later work.

**Native libraries and delivered splits:** The DEX/JADX extractor does not scan native code. Inventory every delivered APK split and its native `.so` libraries; an architecture split can contain the relevant UUIDs even when the base APK's DEX contains none. Check manifest split requirements and `System.loadLibrary`/JNI bridges even if the base contains no native libraries; a required ABI split missing from an archive makes native coverage incomplete. For a targeted device or unresolved UUID, search relevant libraries for textual UUIDs, their byte-order representations, and dynamically assembled bases or tables; use strings only as leads and trace any names or roles to a verified mapping, code path, or independent device evidence. For exact 128-bit targets, `python3 scripts/scan_native_uuid_literals.py base.apk split_config.arm64_v8a.apk --uuid <uuid> --output native-scan.json` inventories and searches the supplied APKs; repeat `--uuid` as needed and include every delivered split. It reports library hashes and literal offsets, but cannot find all dynamic, encrypted or generated values. Record the exact split, library, hashes, method, and coverage. If native code or a required split was not inspected, mark that limitation and do not call a no-hit DEX scan a complete APK negative. For example, iRobot Home 7.18.0 stores the observed `c74e…` family in `libcore_jni.so` in the arm64 configuration split, not in DEX. Do not infer a UUID-to-purpose mapping solely from neighboring strings.

**UUID templates and model scope:** A shared UUID template and a typed GATT call prove an app contains that binding, but not that the binding describes every product supported by the APK. Resolve the exact template base at each call and compute the entire resulting UUID before joining it to a captured value; a shared short template value is not an exact UUID match. Trace the observed product's model selection and active feature path. Preserve independently supported model-specific meanings when they differ; hold a device-specific purpose when the applicable module is unresolved. For example, Nespresso's Aeroccino milk-recipe module uses base `65241910-0253-11e7-93ae-92361f002671`, whereas its coffee-machine module uses `06aa1910-f22a-11e3-9daa-0002a5d5c51b`; their `1990` template results are different UUIDs and must not be conflated.

**Partial UUID comparisons.** A `contains`, prefix, suffix, or regex match on a discovered GATT UUID establishes the role of the matched attribute, but the comparison operand can be only a fragment. Confirm the complete UUID from a declaration, deterministic construction, exact device capture, or authoritative profile reference tied to the same branch. Apply the same check to the parent UUID. Keep unresolved fragments in review notes and omit them from new UUID records. For example, an `8841` substring can match Microchip's 128-bit Transparent UART RX characteristic.

**Multi-UUID protocol constructors:** A decompiled protocol declaration can pass service, inbound characteristic, outbound characteristic and descriptor UUIDs to a single wrapper constructor. The extractor recognizes the source-verified Sonos protocol flow, including its Kotlin mask overload, but other wrappers may still fall back to GATT Service. Resolve the exact argument positions through the wrapper fields and any Kotlin synthetic-constructor defaults, then trace those fields to typed service/characteristic lookups and read, write or notification paths. Review every UUID from the affected declaration; do not promote a role or parent from constructor position alone. Record a descriptor as a descriptor, not a service or characteristic.

**Existing-record reconciliation is mandatory:** For every source-reviewed UUID already in CLUES, compare the exact observed role, parent, company and purpose with every matching existing row. Record disagreements explicitly and queue a source-backed correction; a non-novel UUID is not automatically merge-ineligible or review-complete. In particular, a typed characteristic may expose an older file-level-default or naming-only service misclassification. Remove an unsupported role only after checking other independently supported contexts, and preserve confirmed cross-device reuse rather than collapsing it. Before replacing an existing manufacturer or parent, compare the entire UUID, including its 128-bit suffix, against all cited SDK and manufacturer sources; do not dismiss a conflicting attribution as a different UUID without checking. A device maker may use another company’s published firmware-update protocol: retain the protocol owner and device-specific context, and leave the global parent unset when the manufacturer documents that it varies by application. Run a batch discrepancy report over reviewed observations before calling second-stage review complete. Counts must distinguish distinct normalized UUIDs from repeated per-APK observations. Generate reported UUID lists by joining exact observed literals to actual reviewed records; never expand a numeric range from an observation count. Require an existing source decision and a corresponding CLUES row for every reported existing-record conflict, and flag unmatched items for correction.

**Reused sample UUIDs:** Public tutorials, SDK examples, simulators and test profiles can ship the same full 128-bit UUIDs in unrelated apps or even real products. When company attribution or originality is uncertain, search the UUID in code-friendly forms using `scripts/UUID_Search_Permutations.py` and inspect any matching source. A source-level GATT use can establish the role in that APK but does not establish exclusive ownership, that the code reaches a production device, or that the example author owns the app’s device. In particular, a GATT service or characteristic constructed by an app’s emulator, mock, or test fixture proves only that simulated profile; do not assert the real device’s role, parent, or behavior without independent real-device code, device enumeration, or authoritative protocol evidence. For example, the public [Bleno sample](https://gist.github.com/jhays/7f5a5dc37e683b8ddc8aa72614df5a05) pairs service `27cf08c1-076a-41af-becd-02ed6f6109b9` with characteristic `fd758b93-0bfa-4c52-8af0-85845a74a606`; treat matches as collision leads, never as a global denylist. Verify the actual device use and owner independently; otherwise hold the observation for review with the example citation.

**Bluetooth SIG member assignments.** Cross-check short UUIDs and their exact Bluetooth-base forms against the SIG member UUID table during second-stage review. Record the assigned member and the source-backed SDK or device context when the same value is reused. Verify the exact app feature and typed Bluetooth role before proposing a catalog update.

**Wildcard attribution:** A matching UUID family pattern is a collision lead, not proof that its named company owns every matching value or that each value has the family’s listed roles. Check the cited evidence for the exact UUID and compare independently sourced device contexts. If a wildcard overclaims unrelated devices, preserve the original evidence and replace or narrow the claim to source-supported exact UUIDs, with context-specific roles and parents; hold unresolved uses for review. For example, Valve Lighthouse’s cited `...abcd124` source documents specific UUIDs, while Tunstall locks independently use other values in the same wildcard-shaped base.

**UUID novelty equivalence:** Compare every candidate against all current local CLUES datasets, including ignored ITW captures, using canonical forms before declaring it new. A 16-bit value such as `6666`, its 32-bit form `00006666`, its Bluetooth-base form `00006666-0000-1000-8000-00805f9b34fb`, and the undashed 128-bit form represent the same value. For a Bluetooth-base UUID beginning `0000`, the 16-bit value is hex digits 5–8, not the first eight digits. Collapse only the exact Bluetooth base: a different suffix such as `...9a34fb` is a distinct UUID. Check scoped wildcard patterns separately as collision leads, and rerun affected novelty checks if a comparison bug is found.

**Remote corpus availability:** A missing local or unmounted AndroZoo path does not establish that the exact APK or source archive is unavailable. When the run identifies a remote corpus host, test the exact package/SHA path there via SSH before recording an availability hold. On this setup the corpus is on `user@192.168.40.253` under `/media/user/8TB_APKs/AndroZoo/`; use the known shard and filename, avoid broad volume scans, verify the APK SHA-256, and record local and remote results separately. A failed host connection is an unresolved availability check, not a confirmed missing file.

**Generic managed assembly names:** A Xamarin store can contain real app assemblies named generically, such as `Mobile.Android.dll`, which do not match package-name tokens. If managed scanning returns `unavailable:no_candidate_assembly`, keep the APK incomplete; inspect the exact assembly manifest, app entry points and dependencies to identify app-owned assemblies, then use ILSpy on those with assembly hashes and durable per-assembly checkpoints. Do not assume a generic name belongs to the app without evidence or suppress the error as a zero-result scan. Document remaining framework, native, dynamic and uninspected coverage; only report a targeted follow-up for the components actually reviewed. A package suffix such as `droid` can also match `Android` inside unrelated framework assemblies; if selection exceeds the cap, inspect candidate names and keep the failure retryable while separating app assemblies from framework matches.

**Modern .NET Android assembly stores in XAPK splits:** Inventory every delivered split before declaring managed code absent. MAUI/.NET Android may put its managed payload in the base APK or in an ABI split with no `assemblies/` directory. Check both `lib/<abi>/libassemblies.<abi>.blob.so` (XABA v2) and `lib/<abi>/libassembly-store.so` (XABA v3). Earlier inventory results may have classified the v2 filename as native-only, so re-inventory those APKs before closing managed coverage. The managed scanner decodes these stores, including both ELF32 and ELF64 index layouts and `XALZ` LZ4 DLLs, from APKs and XAPK splits. Identical managed DLLs delivered for multiple ABIs are decompiled once. Then inspect app-owned assemblies with ILSpy. Trace the exact Guid into typed `GetServiceAsync` and `GetCharacteristicAsync` calls. Both inline Guids and named Guid constants can establish the role even when the identifier gives no role hint. Comparisons of an `IService.Id` or `ICharacteristic.Id` against an inline Guid can also bind a UUID to its GATT role. Trace the receiver and nearby read, write, and notify flow for semantic names and exact characteristic purposes. Record the outer XAPK, split, store and DLL hashes in the review artifact. Missing required splits or failed decoding mean incomplete managed coverage. ClearSky Smart Fleet 2.0.2 (`com.jlg.clearsky`) is a regression example: its arm64 split contains `ClearSkySmartFleet.dll` and the `0ccd0a00`–`0ccd0a03` family in `BleSerial.cs`.

**Managed no-hit audit:** A `complete:0` managed scanner result only says its current GATT patterns found no records. Before treating an already processed APK as UUID-free, inventory exact UUID literals in its selected decompiled C# source and inspect BLE-related files. Xamarin code may keep GATT UUIDs as `const string` fields or expression-bodied `GattServiceId`/`GattCharacteristicId` properties, assign them to `Service_UUID` or `Notify_UUID` properties, pass strings directly to `WriteGattCharacteristicAsync` or `ObtainServiceFromDevice`, or construct Java `UUID.FromString(...)` values; these forms can evade a `Guid`-field scanner. Require a trace from each string to a service, characteristic, descriptor, advertisement filter, or other Bluetooth use before promoting it. Exclude assembly GUIDs, AppCenter tokens, generic SDK catalogs, and similar non-device IDs. Distinguish standard CCCD `00002902-0000-1000-8000-00805f9b34fb` as a descriptor; a characteristic wrapper referencing it does not make it a characteristic UUID. ActiGraph `AGBTLEService/Consts.cs` and `AndroidPhone.cs`, Zebra's `ZebraPrinterBleSdk`, Freedom Innovations `GattServiceId.cs`/`GattCharacteristicId.cs`, SKF's pump communication manager, and Demant's `GattServices` are regression examples of source literals that need this audit.

**Protected application payloads:** If a verified APK decompiles to a loader stub with opaque app code, keep UUID coverage unresolved even when JADX or ASC succeeds on the outer DEX. Bind the hold to the APK and affected member hashes and identify the loader evidence. Search any readable code and resources in scope. Analyze a legitimately available alternate build under its own provenance, and record the scope that remains opaque.

After review, reconcile against the current CLUES data by normalized UUID and context, generate one human-readable list of effective new UUIDs, and validate any merge-ready data. Merge only within the user's authorized scope; preserve already-reviewed data and avoid shared-writer conflicts. Record incomplete caches and missing managed/native coverage, and never claim complete source coverage from a partial decompilation. Report counts of reviewed, retained, excluded and unresolved candidates separately. If review is interrupted, checkpoint the remaining queue and resume it before declaring the run complete.

**Durable review ledgers:** Never rewrite a decision ledger by opening the source file for writing while still reading it: that truncates its contents. Write a complete replacement to a separate file in the same directory, validate that it parses and retains every expected APK/UUID identity, then atomically replace the old file; retain a recoverable checkpoint. If a ledger is damaged, preserve the surviving source evidence and rebuild missing pair-level decisions from exact evidence or re-review, marking anything unrecoverable rather than inferring outcomes from aggregate counts.

This continuation is an **agent-led workflow**, not a promise that `extract_clues.py` independently invokes an LLM or resumes after the session ends. The script's raw output and checkpoints do not establish that review was performed.

## What this skill does

Given an Android `.apk` / `.xapk` file or directory, this skill extracts candidate Bluetooth UUIDs into a staging file, then reviews each candidate’s company, role, parent and possible false-positive status. Source-supported results can be reconciled with `CLUES_Schema/data/CLUES_data_LLM_Android_APK_search.json` within the user’s requested scope; incomplete source coverage can leave candidates unresolved.

For each APK it:

1. **Verifies the package requests Bluetooth.** Runs `aapt dump permissions` and looks for `android.permission.BLUETOOTH`, `BLUETOOTH_ADMIN`, `BLUETOOTH_SCAN`, or `BLUETOOTH_CONNECT`. If none are present, the APK is logged as "no BT permissions; skipped" and the skill moves to the next file *without* running jadx — decompiling a non-BT app is wasted time.
2. **Extracts `package_id`, `version_code`, `version_name`** from `aapt dump badging`. These populate the `android_info_array` for every UUID found in the app.
3. **Decompiles to a temp dir — unless the APK was pre-decompiled.** If `scripts/predecompile_apks.py` already decompiled this exact APK (same name, size and fingerprint; same jadx flags), the script reuses it (a directory entry in place; an archive entry is first unpacked into the temp dir, which takes seconds) and the APK's status line ends in `(predecompiled)`; see [Pre-decompiling a corpus](#pre-decompiling-a-corpus-optional). Otherwise: `jadx --no-res --no-debug-info -d <tmpdir> <apk_or_xapk>` (jadx 1.5+ understands `.xapk` natively, so XAPKs do not need to be unzipped first). The `--no-res` flag skips XML resource decoding — UUIDs live in the code, not in the AndroidManifest.
   **When JADX fails, try ASC on the exact APK.** After an OOM, timeout, unusable decompile, or partial cached decompile that omits a candidate-bearing class or the sink needed to review it, use the targeted DEX procedure in [ASC fallback](references/asc_fallback.md) on the exact APK. A partial cache can contain valid files while omitting the needed class; its presence alone does not satisfy the fallback. Before marking source review complete, queue and attempt ASC for affected unresolved observations, recording failures as holds rather than negative results. For AndroZoo, first check the corpus-root `JADX_FAILURES_ASC_FALLBACK.json`; an exact path/hash match with no newly valid cache can go straight to ASC instead of repeating a documented failed JADX attempt. Inspect UUID strings, `UUID.fromString` and `UUID(long, long)` call sites, then decompile only candidate classes and trace values to typed GATT operations. Record source-backed results separately for review. This is an agent-directed fallback: `extract_clues.py` and `predecompile_apks.py` do not invoke ASC automatically, and an ASC finding does not make a failed JADX cache valid or its checkpoint complete. Continue the managed-code/ILSpy and other non-Java checks below even when ASC finds no DEX UUIDs.
4. **Scans decompiled `.java` files for UUID patterns** — regex finds the candidate sites, the script then *reads* the code around each hit rather than relying on the regex alone (per GreyNoise's "regex will not dynamically emulate DEX bytecode" warning):
   - Raw 128-bit UUID string literals (`"xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"`) — picks up `UUID.fromString("...")`, `ParcelUuid.fromString("...")`, log strings, JADX deobfuscation hints, etc.
   - For every literal, the script also captures the **LHS Java identifier** of the assignment (`public static final UUID LIBRE3_DATA_SERVICE = UUID.fromString(...)`) — this becomes the `UUID_name` after light cleanup (strip trailing `_UUID` / `Uuid`, drop Java `m`/`s` member prefixes). Minified jadx leftovers (`f7217p`, single-letter aliases) are rejected — those records get `UUID_name: "Unknown"` and a later APK that has the same UUID with a human-meaningful field name will overwrite it.
   - When JADX has moved the semantic label away from the literal, the scanner also recovers names from **lowered enum rows** (`WIFI_CONTROL = new TwinService("WIFI_CONTROL", …, "uuid")`), **nested sealed-object constructors** that pass a UUID temp into `super(...)`, **anonymous singleton-object fields** (`BulkTransfer = new e0() { … UUID.fromString("uuid") … }`), **constructor parameter roles** preserved in another class (`new BluetoothServiceConfiguration(uuid1, uuid2, uuid3, …)` → `notifyCharacteristicUUID` from the callee signature), and **assigned wrapper constructors** where the target field is the best surviving label (`writeCharacteristic = new BleCharacteristic(serviceId, id)`).
   - Then the script performs a **read-the-code usage trace**: for every `(field, uuid)` pair, it searches the whole file for `getService(field)` / `getCharacteristic(field)` / `setCharacteristicNotification(...)` / etc. A method-name hit is a review lead, not authoritative by itself: resolve the receiver, callee, overload and argument to an actual Android GATT operation before accepting a role or parent. SDK helpers may also be named `getService` or `getCharacteristic`; for example, a helper taking a service map and a characteristic enum is not itself `BluetoothGattService.getCharacteristic`. Trace the service map back to its exact typed service object and validate the child binding.
   - It also recognizes a narrowly structural cross-file UUID-pair wrapper when the constructor has UUID-typed parameters assigned directly to fields named as a service and a characteristic, and the call site passes a UUID field in those argument positions. The APK-wide constructor name/arity must be unique; ambiguous overloads or class-name collisions are ignored. Direct GATT API and explicit catalog evidence still take precedence.
   - **Confirmed non-GATT context filters.** Before classification, source-scoped hints suppress known app/client/analytics identifiers and non-BLE protocol constants when no GATT API sink uses the same field. Ambiguous names such as `CLIENT_ID` are restricted to their confirmed Java package and class; ANTLR ATN serialization UUIDs resolve JADX temporary-variable aliases only in `ATNDeserializer`. A direct `getService(...)` / `getCharacteristic(...)` use of the same field wins. Do not add these findings to the global UUID-value denylist unless the UUID value itself is confirmed never to be GATT.
   - Treat sample or fake message UUIDs, theme/content identifiers, dashboard gauge-configuration IDs, firmware-container record IDs, server-monitoring type/status IDs, and message API request IDs as non-Bluetooth only when their exact occurrence is traced to that use; do not infer a GATT role from unrelated BLE code or another UUID in the same APK. Retain separate typed Bluetooth uses and avoid global UUID bans.
   - Distinguish generic UUID-name lookup tables in scanner apps from device-specific code. A copied multi-vendor catalog may list SIG services, characteristics, descriptors, and units alongside vendor examples; neither the scanner developer nor a blanket file-level GATT classification establishes ownership or role. Treat each catalog entry as a lead, verify its specific source and actual typed use, and preserve independent evidence from other APKs.
   - Trace Kotlin and other wrapper layers: a UUID used to index a map of `BluetoothGattCharacteristic` objects discovered from one service is a characteristic, even if the extractor defaults it to service. Trace that map back to the service and distinguish scan-advertisement filtering from GATT discovery.
   - A small Kotlin constants file can still contain genuine GATT UUIDs. When a discovery callback matches a typed Android characteristic's UUID against a static getter with `Intrinsics.areEqual`, follow that exact getter to its initialized field. A callback that searches all discovered services does not establish a fixed parent.
   - A nearby ordinary `toString()` or analytics mention alone must not suppress an exact UUID literal or field with a verified typed GATT sink; check the specific occurrence and retain unrelated non-Bluetooth IDs as separate scoped decisions. Earlier runs made with a broad window filter may need targeted replay.
   - **Cross-file Android GATT sinks and containers.** Trace uniquely resolved fields into explicitly typed Android GATT calls and constructors, including `UUID.fromString(Owner.FIELD)` and chained `getService(...).getCharacteristic(...)`. A uniquely resolved helper method can also pass UUID arguments to typed Android service and characteristic constructors; use a parent only when that helper adds the constructed characteristic to the constructed service, and track local assignments at each call. Nested service/characteristic containers provide weaker scoped evidence when no direct sink resolves the role. Preserve both roles only where independent direct evidence supports both. Short UUID16 values can be reused by different SDKs: never assign an exclusive SDK owner from the value alone when source shows a collision (for example, `ae00` is used by both Jieli and Suprema; `ffe2` and `ffe3` are used by both AILink and Qingniu).

   **Conditional managed-code follow-up.** The same per-APK pass checks every delivered APK/XAPK split for direct DLLs, legacy `assemblies/assemblies.blob`, and modern `lib/<abi>/libassembly-store.so`. When present, `scripts/managed_clues.py` decodes the assemblies, selects app/UUID-bearing DLLs, decompiles them with `ilspycmd`, and emits UUIDs supported by C# Guid fields with BLE use, inline typed GATT calls, or typed service/characteristic `.Id` comparisons. It also recognizes a 16-byte advertised service UUID array when the field is used with 128-bit service advertisement handling. DEX and managed records are merged by UUID; hand-curated UUIDs are still excluded. The status and checkpoint state `managed=complete:<n>` separately from the JADX result. A missing ILSpy/liblz4 tool, unsupported assembly store, or decompilation failure yields a retryable `managed_incomplete` status and nonzero process exit, so a .NET APK cannot silently appear fully scanned with zero records. A valid `<apk name>.nonjava.tar.xz` sidecar beside the JADX archive supplies decoded DLLs when present; otherwise the managed pass reads the APK directly. ILSpy still decompiles the DLLs on demand. If managed assembly selection exceeds its candidate cap, treat the APK as incomplete: do not report zero UUIDs or absence of a role. For a specific disputed UUID, decode the full assembly store, search every decoded assembly for the UUID in its relevant text and byte encodings, and decompile and trace each matching assembly; a targeted review resolves only that UUID, not the whole APK. Record the assembly hash and any unmatched or undecodable components.
5. **Decides at the file level whether a `.java` file is BLE-relevant.** Two ways a file qualifies (either is enough):
   - **Hard signal:** the file references one of `android.bluetooth.BluetoothGatt*` / `android.bluetooth.le.ScanFilter` / `android.os.ParcelUuid` anywhere.
   - **Constants-class fallback:** the file contains **≥3 `UUID.fromString("128-bit-literal")` calls** with no BLE imports. This catches "pure constants" classes like Abbott Libre3's `DCSGKSConstants.java` (15 UUIDs, zero `BluetoothGatt*` refs — the BLE-aware code lives in *other* classes that import this one) or Harman's `e2/d.java`. A non-BLE config class with a couple of analytics/telemetry UUIDs in URLs (Adobe Edge, Azure App Insights, OneTrust) won't trigger the fallback because those UUIDs sit inside string concatenations, not `UUID.fromString` calls. The fallback is also capped: a file with **more than 64** such literals (`MAX_UUID_FROMSTRING_FOR_BLE_FALLBACK`) is a data table, not a GATT profile, and does not qualify. Ubiquiti's com.ubnt.usurvey shows why: its `xe/m.java` is a product/firmware catalog of 1,182 UUID literals, and together with `xe/f.java` (477) it produced 875 false-positive "GATT Service" records before the cap existed. The same 3–64 window applies to the sibling fallback that counts `String NAME = "<uuid>";` constants (GATT catalogs such as Intellimec's `WedgeGattServices.java`). Files with a hard signal are never capped. A file that hits neither signal is treated as "probably not BLE" — UUIDs in it only survive if a `BluetoothGatt*` identifier sits within ±8 lines of the literal.
6. **Filters Bluetooth-SIG standard UUIDs and already-published member UUIDs and curated CLUES UUIDs.** Any UUID matching the SIG base `0000XXXX-0000-1000-8000-00805F9B34FB` is collapsed to its 16-bit form. Then:
   - The extractor uses `config/sig_assigned_uuid16.json`, a snapshot of the Bluetooth SIG assigned-number lists, instead of excluding entire numeric ranges. For an inferred GATT service, characteristic or SDP service it filters known standard values for that same role; 0x0000 remains a placeholder. For example, unassigned `1888` and `1234`, and a typed GATT characteristic `0001` despite its SIG protocol assignment, must reach source review. The snapshot is not proof of exclusive use or ownership. Refresh it with `python3 scripts/generate_sig_uuid_snapshot.py <assigned_numbers/uuids> config/sig_assigned_uuid16.json` when the local SIG YAML lists are updated, then test standard, unassigned and cross-role values. Re-run a scoped review of old runs that used whole-range suppression; partial caches and dynamic code need separate fallback coverage.
   - SIG member-assigned service UUID16s in `~/Blue2thprinting/Analysis/public/assigned_numbers/uuids/member_uuids.yaml` are noted as review leads. The same value can also occur as a characteristic in another device: retain characteristic-role leads for source-scoped review instead of dropping them solely because a service assignment exists. Member assignment does not establish the device owner or exclusive usage, and same-role reuse and curated-CLUES skips require a separate collision review.
   - **UUIDs already in `~/Blue2thprinting/Analysis/CLUES_Schema/data/CLUES_data_human_verified.json`** (the hand-curated, human-verified canonical CLUES file — renamed from `CLUES_data.json` when data files moved under `CLUES_Schema/data/`) are dropped from the LLM output. Those entries are the project's highest-trust source; re-emitting an auto-extracted version risks a curator accepting a regression on merge. Configurable via `--curated-clues PATH` (pass an empty string to disable the skip-list). The startup log reports how many curated UUIDs were loaded.
   - UUID16s outside all three filters (typically vendor-internal IDs like `0xE104` or `0x8A21`) and all UUID128s not in curated CLUES are kept.
7. **Classifies each remaining UUID as Service vs Characteristic.** Cascading decision:
   - **Definitive usage trace (read-the-code):** if the captured field name is passed to `getService(...)` anywhere in the file → Service. Passed to `getCharacteristic(...)` / `writeCharacteristic(...)` / `setCharacteristicNotification(...)` / similar → Characteristic. This is the same authoritative sink set BLEScope uses for its value-set analysis.
   - **Typed UUID-pair constructor:** when another class's uniquely named constructor accepts UUID-typed args and assigns them directly into semantic service and characteristic fields, a matching call-site UUID field inherits that argument-slot role. This fills wrapper layers whose GATT receiver is inside the SDK; direct GATT API and explicit catalog evidence remain stronger.
   - **Anchor line:** if no stronger usage or typed-pair evidence, look at the UUID's own source line for naming-convention hints (`_SERVICE` / `_CHAR_` / `BluetoothGattService` / `BluetoothGattCharacteristic`).
   - **Window fallback:** if the anchor line doesn't disambiguate, look at the surrounding ±8 lines.
   - **File-level last resort:** if everything is silent (minified field names, e.g. `f15558a`), classify based on whether the file overall mentions `BluetoothGattService`, `BluetoothGattCharacteristic`, or both. Files using only `BluetoothGattCharacteristic` default to Characteristic; otherwise default to Service.

8. **Infers the `company` field per APK.** Cascading resolution, in order of preference (always preferring SIG-official member names when they're a plausible match):
   - **`KNOWN_SDK_UUIDS` table hit (first-pass priority).** The extractor currently uses this curated UUID-to-SDK cache ahead of other company heuristics. Treat the result as a review lead, not proof that every occurrence has the same owner or role: UUIDs, particularly short UUIDs and SDK example values, can be reused. Before merging, compare the exact source and device context against the cached attribution and withhold or split conflicting observations.
   - **Single-APK third-party-SDK detection.** Each UUID literal is annotated with the Java `package …;` declaration of the `.java` file it was found in. If that declaring-package's tokens have **zero overlap** with the host APK's `package_id`, the UUID is flagged as `"Third-party SDK code (declared in Java package <pkg> — distinct from host <host>; Phase-4 identification needed)"`. This catches SDK leakage on a **single-APK basis** without waiting for ≥3 host apps to share the UUID (which is the Phase-4 cluster threshold). Example caught on the May 2026 corpus: `5301` (declared in `com.stidmobileid.developmentkit`) and `00009800-…-00177a000000` (declared in `com.assaabloy.mobilekeys.api.ble`) were flagged on the very first Sesame Smart Spaces scan, even though only one host APK was processed.
   - **`member_uuids.yaml` with token-overlap gate.** If the APK exposes a UUID16 that's listed in `member_uuids.yaml`, *and* that member name shares at least one ≥3-letter token with the package_id, the SIG-official member name wins. So `com.abbott.lingo.wellness` + UUID16 `0xFDE3` → "Abbott Diabetes Care" (token `abbott` matches). The overlap gate is essential: many apps reference UUIDs from shared SDKs (Amazon, Bose, Sony, Qualcomm, Taobao, …) and we **must not** mis-tag a fitness app as "Taobao" just because it links a Taobao-published UUID16. No overlap → fall through to the package heuristic.
   - **Package-name heuristic.** Hard-coded `KNOWN_VENDOR_PACKAGES` map covers ~50 common vendors (Abbott, Dexcom, Harman, Garmin, Withings, Nordic, etc.); fallback is the first non-TLD-like component capitalized (`com.proctur.app222423` → "Proctur (inferred from package id)"; `branded.com.publicansmanhasset` → "Publicansmanhasset (inferred from package id)"). TLD-like and whitelabel tokens (`com`, `co`, `branded`, `app`, `android`, …) are skipped.
   - **Last resort:** `"Unknown"` only when all sources are silent.

9. **Merges across APKs with semantic upgrades.** When the same UUID is seen in multiple APKs, the record's `UUID_name` is replaced whenever a new APK has a higher-scoring identifier (e.g., `LED_COLOR_UUID` beats `f7217p` beats `Unknown`). Same goes for `company` — a non-`Unknown` value replaces an `Unknown`. Each new APK appends a row to `android_info_array` and an entry to `evidence_array`, so the full provenance is preserved.

   **Evidence deduplication (`dedupe_evidence_array`).** Two evidence entries are treated as duplicates and collapsed into a single survivor when *any* of these holds:
   - They share the same `URL` (case-insensitive, after strip) — one URL evidence per Phase-3 mapping, no matter how many sibling records merged in.
   - Both descriptions begin with `Found in decompiled DEX of <pkg> v<ver> (versionCode <code>)` with identical `(package_id, version_name, version_code)`. This is the user-reported pattern where a single APK has the same UUID referenced from multiple Java files — Phase 1 would emit one evidence entry per file (each with a different `Classification source:` or Java field name), but the underlying fact ("this UUID is in this APK build") is one. The `android_info_array` already carries the unique-per-(pkg, version_code) view of the same fact, so multiple evidence rows are pure noise.
   - The full `(description, submitter)` tuple matches (and neither has a URL).

   When two entries collide, the **more informative survivor** wins — preferring entries that captured a Java field name, an authoritative `usage:` classification source, or a third-party-SDK declaring-package annotation. Order is preserved: the survivor lives at the position of the first occurrence, so curator-edited entries stay at the top.

   Dedup runs in three places, so re-running phases or merging on top of existing data is idempotent:
   - Inside `merge_records` after each per-UUID extend.
   - As a final pass in `save_output` before writing.
   - Inside `apply_apk_url_evidence.py` and `apply_uuid_name_resolution.py` after their append step, so re-running those scripts never restacks the same URL or Phase-5 note.
7. **Attempts to pair Characteristics with their parent Service** using a single candidate found in the same `.java` file. When no candidate or multiple local candidates exist, `parent_UUID` is omitted; services from unrelated files are not used to invent a parent.
8. **Emits one CLUES record per unique UUID.** Each record carries an `android_info_array` entry tagging which package(s) it was found in. When the same UUID turns up in multiple APKs, the entries are merged: the UUID gets a single record with multiple `android_info_array` items.
9. **Deletes the temp jadx output dir.** Every APK's decompilation is removed before the next one starts. The persistent output is only the JSON file. (A reused pre-decompiled tree is shared and is never deleted.)

## Prerequisites — confirm before starting

- **`jadx` ≥ 1.5** must be installed. `brew install jadx`. Earlier versions don't understand `.xapk` and would need a manual `unzip → base.apk` step.
- **`aapt`** from the Android build-tools must be reachable. `brew install android-commandlinetools` installs it under `/opt/homebrew/share/android-commandlinetools/build-tools/<ver>/aapt`. The script auto-discovers the newest installed `aapt`.
- **`python3`** (any 3.9+).
- **For APKs containing Xamarin/.NET assemblies:** `ilspycmd` on PATH (`dotnet tool install --tool-path ~/.local/bin ilspycmd`), or set `APK_CLUES_ILSPYCMD` to its executable. Compressed Xamarin assembly stores also need `liblz4` (`brew install lz4` on macOS). These tools are not invoked for ordinary DEX-only APKs. The script looks for the Homebrew .NET runtime when a tool-path `ilspycmd` needs `DOTNET_ROOT`. On macOS, it defaults `DOTNET_PROCESSOR_COUNT=2` for each ILSpy process to limit CPU use alongside JADX; set the environment variable explicitly if a different limit is appropriate.
- **Disk space for jadx output.** A single decompilation can produce 1–4× the APK size in `.java` files. The script writes to `$TMPDIR` (or `/tmp` if unset). Make sure the tmpfs has at least 4 GB free before pointing the skill at a folder of fat APKs (e.g. Dexcom Stelo 170 MB → ~600 MB of Java). For a corpus you will process more than once, decompile it once up front instead — see [Pre-decompiling a corpus](#pre-decompiling-a-corpus-optional).

## Pre-decompiling a corpus (optional)

jadx dominates the per-APK cost, and Phases 1, 4 and 5 can each decompile the same APK again. For a corpus you will process more than once, decompile it once up front with `scripts/predecompile_apks.py`; everything that would run jadx then reuses the result:

```bash
python3 scripts/predecompile_apks.py /media/user/8TB_APKs/AndroZoo/apks/00 \
    --base /media/user/8TB_APKs/AndroZoo/apks
# -> /media/user/8TB_APKs/AndroZoo/apks_jadx/00/<apk name>.jadx.tar.xz  (predecompile.json + sources/)
```

- **Layout.** Output goes to `<BASE>_jadx/`, mirroring BASE; BASE defaults to the directory passed. Pass `--base` at the corpus root so every shard lands in one `apks_jadx/` tree beside `apks/`, not a `00_jadx/` sibling inside it.
- **One archive per APK.** Each entry is an xz-compressed tar holding `predecompile.json` (first) and jadx's `sources/`. A jadx tree is tens of thousands of small `.java` files. Written straight to the corpus drive, those files stalled its 8 TB drive-managed SMR disks within half an hour: every jadx ended up waiting on the ext4 journal at ~6 writes/s, which also starved everyone else reading APKs from the disk. As loose trees they also take ~20× the space of the archives. jadx therefore writes into `--work-dir` (default: the system temp dir; it should be a local SSD with room for the trees of the APKs in flight, so the driver holds new jobs while it has less than `--min-work-free-gb`, default 20). The driver packs each finished tree and renames the archive into place. `--format dir` writes plain `<apk name>.jadx/` trees in place instead, for an output root on SSD or CMR storage. Readers accept both forms; a directory goes first when both exist.
- **Non-Java sidecar.** `python3 scripts/predecompiled_nonjava.py --base <BASE> --paths-file <APK-list>` checks the same APKs for Xamarin/.NET DLLs and `assets/index.android.bundle`. For Xamarin assembly stores, it decodes the DLL payloads. When either kind is present it writes one `<apk name>.nonjava.tar.xz` beside the JADX entry, with `nonjava.json` first and the decoded DLLs and/or raw React Native bundle afterward. The metadata binds it to the APK's name, size, and fingerprint; incomplete or stale sidecars are ignored. This stages inputs only: it does not claim ILSpy C# decompilation or Hermes JavaScript recovery. The managed scanner prefers valid staged DLLs and falls back to reading the APK directly. Keep the APK itself for DEX/smali fallback and for any asset type not staged here.
- **AndroZoo managed-only preprocessing without an LLM.** The corpus host has a deployed copy of this script and its Python dependencies at `/home/user/Blue2thprinting/Scripts/apk_clues_preprocess/`. Run `python3 /home/user/Blue2thprinting/Scripts/apk_clues_preprocess/preprocess_managed_apks.py /media/user/8TB_APKs/AndroZoo/apks/00 --output /media/user/8TB_APKs/AndroZoo/managed_apk_inventory_00.jsonl --stage --base /media/user/8TB_APKs/AndroZoo/apks --work-dir /tmp --jobs 1` there; use the whole `apks` root and a corpus-wide report name for a full pass after checking space. It reads ZIP directory entries for every APK, records the exact direct DLL, legacy blob or modern ELF-store members in a resumable JSONL inventory, and decodes/stages DLL sidecars only for managed hits. `--stage` can be omitted for an inventory that writes no DLL sidecars. `runtime_without_assemblies` flags a delivered Xamarin/.NET runtime without a delivered DLL container; `absent` means only that no payload or runtime marker appeared in the supplied file or XAPK splits. Existing valid sidecars are reused. This pass runs no JADX, ILSpy or LLM and produces no CLUES decisions; later source review still traces UUID roles, names and applicability.
- **React Native review.** Inventory bundled JavaScript across the selected corpus and revisit previously DEX-only APKs; separately analyze or explicitly queue compiled Hermes bundles. A successful DEX scan or staged sidecar is not bundle coverage. When available, compare reviewed bundle UUIDs with local bt2 live observations using privacy-safe aggregate queries. See [React Native and Hermes coverage](references/hermes_fallback.md).
- **Cordova and Capacitor review.** Inventory the shipped entry point and its app JavaScript chunks under `assets/www/` or `assets/public/`. Confirm the framework through its bridge manifest or registration. Reuse exact APK and member hashes from the NamePrint supplemental inventory when available. Trace the UUID arguments from the app call to the bundled Bluetooth bridge’s service and characteristic parameters. For example, the Presto Streamer setup uses a Cordova plugin under `assets/public/plugins/` and app logic in a hashed JavaScript chunk. Keep generic bridge declarations separate from app calls.
- **NativeScript review.** Look for a NativeScript runtime or framework assets and inventory JavaScript under `assets/app/`. Use the app package manifest to identify the entry point, then follow its imports and chunks to the Bluetooth calls. Review scan service filters and characteristic lookups at the app call site. Record the exact APK and bundle hashes and the supporting source locations. Treat a bundled Bluetooth module as a lead until application code reaches it.
- **Reuse is automatic.** `extract_clues.py` looks for `<ancestor>_jadx/<rest of path>.jadx[.tar.xz]` under every ancestor directory of each APK, so no flag is needed, and it keeps working if the drive is mounted elsewhere. For trees kept somewhere else, use `--predecompiled-dir DIR` (repeatable) or `$APK_CLUES_PREDECOMPILED_DIRS`. `--no-predecompiled` turns reuse off.
- **Same result as a live run.** The driver builds its command with `extract_clues.jadx_command()` and decompiles the same target (an XAPK's base APK). Extractor output from a reused tree was byte-identical to a live run's in testing.
- **Trust rules.** An entry is used only when its `predecompile.json` matches the APK's name, size and fingerprint (SHA-1 of the first 4 MiB plus the size) and the `--show-bad-code` setting. Timeouts, OOMs and failed decompiles never become entries, so those APKs are still decompiled live. Entries are renamed into place only once complete.
- **Deep Phase 5** decompiles with `--show-bad-code`, a different decompilation stored as `<apk name>.jadx-show-bad-code.tar.xz`; produce those with `predecompile_apks.py --show-bad-code`. Without them, the deep pass decompiles live.
- **Agents and manual steps.** `run_unit_agents.py`'s evidence script and the Phase 4/5 decompile steps check first: `python3 scripts/predecompiled_cache.py --extract-to <tmpdir> <apk>` prints a directory containing `sources/` (a directory entry itself, or `<tmpdir>` with the archive unpacked into it), or exits 1 if there is none. Without `--extract-to` it prints the entry, which may be an archive.
- **Scheduling.** The driver fills the machine without over-committing RAM. It runs the largest DEX first and sizes each jadx's threads and `-Xmx` from its DEX. An explicit `-Xmx` matters because jadx's launcher otherwise lets *each* JVM take 70% of RAM. Jobs start while the CPU-slot and heap budgets allow, and a job's heap and all but one of its CPU slots return to the pool the moment its JVM exits; the last slot is held until the tree is packed (defaults: `--jobs` = CPUs, `--cpu-slots` = 1.25 × CPUs, heap = 90% of MemAvailable). A jadx that runs out of heap retries with double. Re-running resumes, skipping APKs that already have a valid entry. `--bt-only` skips the non-Bluetooth APKs that `extract_clues.py` never decompiles.
- **Sizes.** At the end, or with `--report`, it prints decompiled-source vs. APK vs. DEX ratios for all APKs and for the Bluetooth subset. It covers the sources' apparent size, what they would take on disk as a tree (every small `.java` file rounds up to a 4 KB block), and what the entries actually occupy (`stored`: the archives, plus any directory entries). It writes them to `_predecompile_summary.json` beside the entries.
- Measured on AndroZoo shard `00` (2026-10-12): 494 of 495 APKs have usable archives. Those 494 APKs total 22.34 GB; jadx produced 60.00 GB of sources (2.685× APK bytes, 3.692× DEX bytes; per-APK median 2.483×, p90 5.881×) in 8,042,971 files. Loose trees would occupy 84.65 GB (3.789× APK bytes); the archives occupy 4.05 GB (0.181× APK bytes, 6.8% of sources). The usable entries account for 20.6 jadx job-hours; one other APK ran out of memory even with a 32 GB heap. At the same ratios, a ~5.4 TB corpus would produce ~14.5 TB of sources in ~1.94 billion files, or ~1.0 TB of archives.
- APK discovery skips any directory holding `_PREDECOMPILED_JADX_ROOT.json`, so pointing the extractor at a parent of both `apks/` and `apks_jadx/` won't walk millions of `.java` files.

## SDK inventory before UUID review

For each extraction, pass `--sdk-inventory-dir <run>/sdk-inventories` to `extract_clues.py`. It inventories the same source tree before cleanup, without a second JADX run, and writes one APK-SHA-256-named report per processed Bluetooth APK. A resumed extraction checks the APK and catalog hashes and refreshes a cache-based report if a cache appears or its metadata changes; a missing or stale report is regenerated from a matching cache and the APK without rerunning JADX. If no source cache exists, the report marks source coverage absent; XAPK-only checkpoint inventories cover the outer archive rather than nested splits. Preserve the reports outside committed CLUES data. For source-incomplete APKs, keep the partial/absent coverage explicit and use the prescribed ASC fallback; do not trigger a new JADX run merely to inventory an APK whose cache is absent.

For an existing APK, run `python3 scripts/inventory_bt_sdks.py --apk <apk> --output <run>/sdk-inventories/<unique>.sdk-inventory.json`. It reuses a matching JADX cache and non-Java sidecar when available, without decompiling. If only a source tree or archive is available, `--sources <tree-or-archive>` also works; record that its APK binding is unverified unless the tool validates its metadata against `--apk`. Group a run using `python3 scripts/summarize_bt_sdk_inventory.py <run>/sdk-inventories --output <run>/sdk-groups.json`.

Review `config/bt_sdk_catalog.json` and the per-file indicators before resolving UUIDs. The catalog contains source-reviewed identities and explicitly marked unverified legacy leads. It recognizes package prefixes, distinctive class-and-string combinations, combinations of long source strings, exact library names, and version-specific source or library SHA-256 fingerprints. A protocol-signature match may identify a client using an SDK protocol rather than bundled SDK implementation code. Grouped reports associate exact source paths and UUID literals with SDKs, highlight SDK/host or cross-SDK overlaps, and surface repeated matching library fingerprints. They are leads, not a complete UUID scan: obfuscated, dynamically constructed, managed, native, or oversized-source UUIDs can be missing. A file can combine code from several vendors, so a file-scoped SDK match does not establish that every UUID on every line belongs to that SDK. An SDK found in an APK does not establish which peripheral owns a UUID or its role; verify the actual source use, device context, company, role and parent before merging. Do not discard SDK UUIDs simply because they come from an SDK, or apply one SDK's ownership to an unrelated reuse of a UUID.

When source review establishes a reusable SDK identity, add a distinctive indicator with its supporting source/reference and review status to the catalog; retain unverified leads as such. Avoid generic package prefixes or unqualified strings, and never treat a changed hash as proof that an SDK is absent. Re-run the catalog tests after changes.

## How to invoke

### User-facing (Claude Code slash-command form)

End users trigger the skill through the standard slash-command. The arguments after the slash are interpreted as one or more paths (APK files, XAPK files, or directories), optionally followed by any of the Python CLI flags listed below:

```
/apk-clues-extract /Volumes/2TB_ExFAT/__BLUUID_APKS/0002 \
    /Volumes/2TB_ExFAT/__BLUUID_APKS/0003 \
    "/Users/user/Downloads/DexcomStelo/Stelo by Dexcom_2.1.0.2972_APKPure.xapk"
```

**Slash-arg pass-through.** The harness gives the agent the entire free-form argument string, so any flag of `extract_clues.py` (`--parallel`, `--output`, `--session-output`, `--no-resume`, `--submitter`, …) is valid directly on the slash command. The agent appends them verbatim to the Python invocation:

```
/apk-clues-extract /Volumes/2TB_ExFAT/__BLUUID_APKS/0002 --parallel 4 --output /tmp/clues.json --session-output /tmp/just-the-new-ones.json
```

**Append behavior (important).** With no flag changes, the skill **merges into the existing `--output` file** — it does NOT start fresh. New UUIDs append; UUIDs already in the file gain new `android_info_array` / `evidence_array` entries from this run. The checkpoint sidecar (`<output>.processed.json`) skips APKs whose SHA-1 is already recorded.

To start fresh: either point `--output` at a new path, delete the file beforehand, or pass `--no-resume` (which ignores the checkpoint but still merges into the existing JSON — usually not what you want for "start fresh").

**Capturing just-this-run changes.** When you want a separate file listing only the UUIDs that *this invocation* added to the corpus (so you can review or share what one APK / one folder contributed without diffing the whole file by hand), pass `--session-output`:

```
/apk-clues-extract /Volumes/2TB_ExFAT/__BLUUID_APKS/0004 \
    --output CLUES_data_LLM_Android_APK_search.json \
    --session-output /tmp/run-0004-new-uuids.json
```

After the run, `/tmp/run-0004-new-uuids.json` contains only records whose UUID was *not* present in the `--output` file at the start of the run. UUIDs that this run merely added new package observations to are NOT included — their full state is in `--output`, and they pre-date the session.

### What the agent runs internally

When the skill is invoked, the agent translates the user's paths into one call to `extract_clues.py`. The full command-line interface:

```bash
APK_CLUES_MODEL=<your model id> python3 /Users/user/.claude/skills/apk-clues-extract/scripts/extract_clues.py \
    <path1> [<path2> ...] \
    [--output CLUES_data_LLM_Android_APK_search.json] \
    [--session-output FILE.json]   # write only UUIDs not present in --output at start of run
    [--semantic-upgrades-output FILE.json]  # write Unknown->named / Unknown->company upgrades
    [--submitter "Claude (Opus 5.5)"] \
    [--parallel N]      # default 1 (serial). N=4 is a good fit for an 8-core box.
    [--progress-interval 100]  # checkpoint progress + Unknown-name count every N APKs
    [--no-resume]       # ignore checkpoint and re-process every APK from scratch
    [--search-unknown]  # re-process APKs that contributed UUID_name=='Unknown', then run deep Phase-5 RE
    [--phase5-deep-re]  # run only the deep Phase-5 RE pass on existing Unknown records
    [--phase5-deep-re-output FILE.json]  # optional mapping report from the deep Phase-5 RE pass
    [--keep-tmp]        # only for debugging; default is to wipe the tempdir after each file
    [--sdk-inventory-dir DIR]  # per-APK, SHA-256-bound SDK review inventories
    [--sdk-catalog FILE]       # optional catalog override for those inventories
    [--predecompiled-dir DIR]  # extra root of predecompile_apks.py output (repeatable); the default <ancestor>_jadx/ layout needs none
    [--no-predecompiled]       # always run jadx, ignoring pre-decompiled output
```

`<pathN>` can be any mix of APK files, XAPK files, and directories — directories are walked recursively. Duplicates (same APK reached via multiple paths) are skipped via the checkpoint.

**Worked example** — the agent's bash translation of the slash-command above:

```bash
APK_CLUES_MODEL=<your model id> python3 /Users/user/.claude/skills/apk-clues-extract/scripts/extract_clues.py \
    /Volumes/2TB_ExFAT/__BLUUID_APKS/0002 \
    /Volumes/2TB_ExFAT/__BLUUID_APKS/0003 \
    "/Users/user/Downloads/DexcomStelo/Stelo by Dexcom_2.1.0.2972_APKPure.xapk" \
    --output /Users/user/Downloads/clues-run/candidates.json \
    --parallel 4
```

Equivalent serial form (each call accumulates into the same output file via the merge logic — useful when inputs arrive incrementally, e.g. the user pulls one APK at a time from a phone):

```bash
OUT=/Users/user/Downloads/clues-run/candidates.json    # run-specific staging output
python3 .../extract_clues.py /Volumes/2TB_ExFAT/__BLUUID_APKS/0002 --output "$OUT" --parallel 4
python3 .../extract_clues.py /Volumes/2TB_ExFAT/__BLUUID_APKS/0003 --output "$OUT" --parallel 4
python3 .../extract_clues.py "/Users/user/Downloads/DexcomStelo/Stelo by Dexcom_2.1.0.2972_APKPure.xapk" --output "$OUT"
```

The single-invocation form is preferred when the inputs are known upfront — the parallel pool stays warm across all paths. Both produce identical output because of the checkpoint + merge.

**Default behavior: all six phases + a final post-flight sort run.** After Phase 1, the agent **automatically** runs Phase 2 (Play Store company enrichment), Phase 3 (re-download URL evidence), Phase 4 (shared-SDK identification), Phase 5 (re-investigation of UUIDs still named "Unknown" in this session), Phase 6 (extract lessons learned from Phases 2–5 and patch `extract_clues.py` so the next first-pass benefits), and a final post-flight invocation of `CLUES_Schema/scripts/SortCLUES.py` that re-sorts every data file in `CLUES_Schema/data/` into the project's canonical (company, UUID_purpose, UUID) order so git diffs stay reviewable. These phases are agent-driven loops, not separate slash commands. These phases include the mandatory source review described above; unresolved candidates remain outside merge-ready CLUES rather than being presented as fully resolved.

To opt out of one or more phases, pass any of these flags on the slash command and the agent will skip them:

- `--phase1-only` — stop after Phase 1 (raw, offline extraction; also skips the post-flight sort)
- `--no-phase-2` — skip Play Store company enrichment
- `--no-phase-3` — skip URL evidence
- `--no-phase-4` — skip shared-SDK cluster identification
- `--no-phase-5` — skip re-investigation of Unknown UUID names
- `--no-phase-6` — skip self-improvement (do not patch `extract_clues.py`)
- `--no-sort` — skip the post-flight `SortCLUES.py` re-sort (use when sibling data files have uncommitted hand-edits the user wants preserved)

Reasons to opt out:
- **Reproducibility-sensitive runs:** Phase 1 is the only deterministic phase (network-independent). If you need a result that's bit-stable across re-runs, pass `--phase1-only`.
- **1000+ APK corpora:** the Phase-4 loop is per-cluster O(decompile + WebSearch); 50 clusters can add 1-3 hours. If you'll do that curation later, pass `--no-phase-4`.
- **Read-only audit:** if the user is reviewing the skill without authorizing source edits, pass `--no-phase-6` so `extract_clues.py` is untouched.
- **Offline environment:** perform the second-stage review using available source and cached evidence; record unavailable lookups and unresolved attribution. Skip all review only if the user explicitly requests extraction-only work.

The agent's flag-handling: it parses the slash-command args, peels off `--phase1-only / --no-phase-N`, passes the remaining args to `extract_clues.py`, then decides phase-by-phase whether to invoke the helpers below.

**Parallelism (`--parallel N`).** Each worker runs the per-APK pipeline (aapt + jadx + scan + classify) in its own process. The main thread serializes merge + output writes. jadx is internally multi-threaded (9 threads by default), so the practical ceiling is `min(cpu_count() // 2, len(targets))` — beyond that you'll thrash. On a 1,000-APK corpus this brings wall time from ~10h down to ~2.5h on an 8-core machine.

**Resumability (checkpoint).** A sidecar file `<output>.processed.json` records the SHA-1 + status of every APK the driver has seen. Re-running the same command will skip APKs already recorded with `status: ok:*`. To force a full re-scan, pass `--no-resume`. The checkpoint also survives Ctrl-C: at most the in-progress APKs are lost. SHA-1 is over the first 4 MiB of the APK + its size — fast and sufficient to detect a republished build.

**Targeted re-extraction + deep Phase-5 RE (`--search-unknown`).** Re-runs Phase 1 against only the APKs that originally yielded records with `UUID_name: "Unknown"` (or empty/missing) in the current `--output`, then runs the deep Phase-5 reverse-engineering pass over those same Unknown UUIDs. The target set is derived from each Unknown record's `android_info_array[].package_path` field, deduped to unique APK paths. For each derived APK, the checkpoint's `status: ok:*` is *ignored* (so the APK is re-processed even though it's already in the sidecar), but the rest of the checkpoint is preserved untouched — non-target APKs aren't re-scanned and aren't dropped from the sidecar. This is the right tool when Phase 1's classifier has improved or when the remaining names need behavioral recovery from decompiled code. Positional path args act as a filter when given — only Unknown-record APKs whose absolute path matches or sits under one of those paths are processed. Paths that no longer exist on disk are skipped with a warning. The flag makes the positional path argument optional. Example:

For AndroZoo APKs, `package_path` is stored as `AndroZoo/apks/...` rather than a machine-specific absolute mount path. Keep CLUES evidence descriptions short and human-readable: state what was found, whether its role was source-reviewed or remains an inference, and any app-specific parent needed to explain a disagreement. Do not put long source-file paths, line-number lists, or repeated APK paths in descriptions. Preserve detailed source-review citations separately in the external review artifacts, using relative `AndroZoo/apks_jadx/...` paths; `package_path` remains the concise CLUES provenance. `--search-unknown` resolves relative APK paths on the Linux corpus mount; set `ANDROZOO_ROOT=/path/to/AndroZoo` if that mount moves. Other APK paths retain their input form.

```bash
# retry every Unknown-yielding APK in the corpus
python3 .../extract_clues.py --search-unknown --output /Users/user/Downloads/clues-run/candidates.json --parallel 4

# retry only Unknown-yielding APKs that live under one specific folder
python3 .../extract_clues.py /Volumes/2TB_ExFAT/__BLUUID_APKS/0998 --search-unknown --output /Users/user/Downloads/clues-run/candidates.json --parallel 4
```

Idempotent + convergent: each invocation re-derives the Unknown set from the current `--output`, so successive runs queue progressively fewer APKs as names get resolved. In `--search-unknown` mode, `--session-output` can legitimately contain zero records because no UUIDs were newly discovered; use `--semantic-upgrades-output /tmp/upgrades.json` when you want the audit artifact that matters for this mode: existing records whose `UUID_name` or `company` improved. If `--search-unknown` and `--session-output` are both set but `--semantic-upgrades-output` is omitted, the extractor automatically writes a sibling `*_semantic_upgrades.json` report. Long runs emit built-in checkpoint progress every `--progress-interval` APKs (default 100), including the remaining `UUID_name: "Unknown"` count.

The deep Phase-5 portion of `--search-unknown` decompiles each target APK with `jadx --show-bad-code` in addition to the normal flags, because JADX often hides the callback/listener body that contains the useful BLE dataflow unless that flag is enabled. It then performs a targeted local reverse-engineering pass:

- Captures loose UUID assignments, including instance fields such as `this.avion_char_out_uuid = "..."`, not only `UUID.fromString(...)`.
- Traces obfuscated UUID constants through service-discovery comparisons into `BluetoothGattCharacteristic` alias fields.
- Classifies service UUIDs from `BluetoothGattService.getUuid().compareTo(...)` and `getService(...)`, correcting Phase-1 file-level defaults when needed.
- Reads alias behavior: write helpers, `writeCharacteristic`, `readCharacteristic`, `setCharacteristicNotification`, descriptor notification enables, and `onCharacteristicChanged`.
- Uses GATT sinks and nearby UI/log/action strings (`BluConsole`, `EXTRAS_CONSOLE_TEXT`, send-button command paths, proxy PDU flow) to support role classification and preserve exact meaningful field names such as `avion_char_out_uuid`.
- Behavior alone never creates a `UUID_name` or a host-package-prefixed label. The APK package ID identifies the app, not the owner of every UUID in its bundled code; a UUID may come from a shared third-party SDK. Deep Phase 5 writes a name only when a meaningful UUID field or GATT alias name is recovered from source. Otherwise it can still record a grounded GATT role and evidence while leaving the name Unknown. Existing non-Unknown names are preserved.

Use `--phase5-deep-re` when you want **only** this deep Phase-5 pass against the current `--output` without re-running normal extraction first. It uses the same Unknown-record target derivation and accepts the same optional positional path filter:

```bash
python3 .../extract_clues.py /tmp/two-apks \
    --output /Users/user/Downloads/clues-run/candidates.json \
    --phase5-deep-re \
    --phase5-deep-re-output /tmp/deep_phase5_mapping.json \
    --semantic-upgrades-output /tmp/deep_phase5_upgrades.json
```

**Deep Phase-5 resumability (checkpoint sidecar).** The deep Phase-5 pass `jadx --show-bad-code`-decompiles one APK at a time — minutes each, hours for a whole corpus — and the recovered names are only applied to `--output` at the very end. To survive an interruption (OOM, reboot, Ctrl-C, a killed process) it checkpoints **per APK** to a JSON-Lines sidecar `<output>.phase5_deep.jsonl`: each finished APK appends one line `{sha, path, status, mapping}` and the line is `fsync`-ed, so at most the single in-flight APK's work is lost. Re-running the *same command* replays the sidecar — APKs already recorded (matched by APK content SHA-1) are skipped and their recovered names restored from disk — so the run resumes from the next un-decompiled APK instead of starting over. A torn final line from a crash mid-append is detected and ignored. On **clean completion** the sidecar is deleted, so a later re-run re-derives the Unknown set fresh (it does not wrongly skip APKs a previous successful run already handled). `--no-resume` discards the sidecar up front and re-decompiles everything. This applies to both `--phase5-deep-re` and the deep-Phase-5 portion of `--search-unknown`. The sidecar is independent of the Phase-1 `.processed.json` checkpoint — and `--phase5-deep-re` deliberately ignores `.processed.json` (a Phase-1 `ok:*` status means "extracted", not "deep-RE'd", so it must not suppress deep Phase-5 targets).

- The default `--output` is `data/CLUES_data_LLM_Android_APK_search.json` (relative to the script’s working directory). For the default reviewed workflow, create a durable run-specific staging directory and explicitly pass `--output <run>/candidates.json`; do not write provisional extractor output into shared CLUES data. Existing records in the chosen output are loaded at start.
- `--submitter` is the label credited on every evidence entry the run writes, so it must name the model actually doing the work. Claude Code does not tell child processes which model is running, so **prefix every script command with `APK_CLUES_MODEL=<your model id>`**, using the exact model ID from your system prompt (`APK_CLUES_MODEL=claude-opus-5-5` → `Claude (Opus 5.5)`). Each Bash call starts a fresh shell, so an earlier `export` does not carry over. `scripts/submitter.py` resolves the label the same way for every script: `APK_CLUES_SUBMITTER` or `CLUES_SUBMITTER` (a finished label, used verbatim), then `APK_CLUES_MODEL`, then the fallback `Claude (Opus 5.5)`; `--submitter` overrides all three for one `extract_clues.py` run. The extractor prints the label at startup (`[*] submitter=…`), so check it. Sub-agent results carry their own label; see **Credit each result to the model that produced it** under the sub-agent architecture.
- `--keep-tmp` retains the per-APK jadx output (under `$TMPDIR/apk_clues_<pid>_<sha>/`) for manual inspection. Off by default — production runs should delete to save disk.

## Output format

**Company is required before merging into CLUES.** Keep first-pass candidates with unknown or unverified company in an external review inventory; do not add them to the CLUES data until the UUID’s company is supported by source context or a reliable product/SDK source. An APK package or publisher alone does not establish ownership of a bundled third-party SDK. Resolve source-backed GATT roles and parent relationships, and remove false positives before presenting the merge for review. Do not add evidence that merely repeats `android_info_array` or says a GitHub search is pending; preserve research status in the external audit.

**Generic Bluetooth UUID registries.** An enum can accept a UUID read from any discovered characteristic. Require a UUID-specific call path from that enum result to a device-profile action, and verify the app reaches that profile. Record registry-only sightings in the review inventory.

**App-specific SDK reachability.** Before adding an APK as evidence for a UUID, trace the host feature through the applicable SDK profile branch to that UUID’s typed Bluetooth operation. A bundled SDK, registered React Native module, exported JavaScript wrapper, generic SDK initialization, or iBeacon scanning does not by itself establish that the host reaches an unrelated GATT configuration, firmware-update, or device-profile feature. Hold unproven app-specific associations in the review inventory; SDK source may still establish the UUID’s meaning if its provenance is accurately scoped. Record conditional device-type branches and missing native or split coverage without claiming a runtime connection.

For each decisive profile or update guard, trace the actual host-created object's initial values and assignments into the selected branch, including default `false`/`null`, constructor defaults, aliases and required firmware payloads. Reaching a manager, probing a service, or enabling notifications does not alone prove that a guarded device profile or firmware transfer can execute. If the guard cannot be resolved, retain a scoped hold and recheck other decisions produced by the same inference.

**Batch artifact identity.** For each APK in a grouped review, bind the package ID, version, verified APK SHA-256, source archive and cited source files to that exact artifact. Before publishing a merge packet, validate every generated row against the source manifest and APK metadata; never reuse the last loop iteration’s APK or archive fields across other packages. Stop and correct the whole affected batch when any package/hash/version mapping disagrees, and audit other outputs produced by the same generator. Normalize Bluetooth-base UUIDs explicitly before dispatching per-UUID logic; a full UUID such as `0000ef00-0000-1000-8000-00805f9b34fb` does not end with `ef00`. Validate each output role, parent, purpose and disposition against that exact normalized value; never assume hardcoded proposal counts prove the mapping is correct.

**Obfuscated parser identifiers.** ANTLR ATN deserializers may be renamed to a short package/class while retaining four serialized-format UUIDs and the `Could not deserialize ATN with UUID` error string. Those exact parser-context occurrences are not Bluetooth evidence. Check the defining source and avoid a global UUID denylist: the same literal in an independent GATT context must remain eligible. Previously produced candidates still need source review after the extractor is updated.

**Check sources for internal contradictions.** A vendor protocol table can disagree with its own field names or data layout (for example, channel A versus B). Do not silently choose one conflicting label: retain only the supported shared function, record the ambiguity, and seek independent evidence before asserting the disputed detail.

**Functional UUID purposes are required.** Write a concise, human-readable function
supported by the APK source or a cited GitHub source. A GATT role, app identity,
parent UUID, source location, discovery method, or field name alone is not a
purpose. When APK source does not establish the function, search GitHub in Chrome
and cite the supporting GitHub page in `evidence_array` if it provides the answer.
If neither source establishes it, write exactly `The purpose is unknown.` Record
provisional or unsearched status in evidence, not in `UUID_purpose`.

For GitHub fallback, run `python3 /Users/user/Blue2thprinting/Analysis/CLUES_Schema/scripts/UUID_Search_Permutations.py <UUID128>` and search the output forms in Chrome: dashed, undashed, fully byte-reversed undashed, and fully byte-reversed C arrays both with and without spaces. For a Bluetooth-base UUID16, also search its short form with enough product context to distinguish reused values. The script's byte reversal reverses all 16 bytes; it is not the mixed-endian GUID layout. The script prints undashed, reversed undashed, dashed, then the two C-array forms; read its labels instead of assuming a different order. Bind each recorded count to the exact query shown on the result page and verify the query matches its form before accepting the audit. Record each attempted query and any search limitation in the research audit. Do not treat an unsearched form or a blocked search as a negative result. A search-result count or snippet is only a lead: open and inspect relevant matching code and its surrounding call sites, record the actual source URLs and findings, and cite any source used. If a hit has not been inspected, mark it unreviewed; do not report the GitHub code review as complete or assert that no useful evidence exists.

**Instructions for Luna and other research agents:** For each UUID, follow its
value from declaration to Bluetooth service/characteristic use and to the
application operation or packet parser. Describe the specific action or data
(e.g. "Reports tire pressure from the sensor" or "Writes a lighting schedule to
the controller"). When the evidence establishes the device's overall function,
connect the UUID's action to that device in one short sentence; do not substitute
a generic device description for the UUID's own role. A label such as TX, data,
characteristic, service, or "role remains an extractor inference" does not by
itself explain purpose. Do not infer direction, data type, owner, or device
function without source evidence. RX and TX are relative to a particular endpoint;
identify the endpoint and trace the actual read, write, or notification path,
then cross-check protocol documentation before describing command direction. In obfuscated code, trace each exact UUID through
the stored characteristic field into callbacks and decoders; named log messages,
output files and parsed event labels can reveal a function when the field name
does not. Verify that the label belongs to that exact dataflow and do not guess
more than the source supports. Review surrounding consumers, callbacks and
packet parsers; if the APK does not resolve function, search GitHub in Chrome for
the exact UUID and cite any page actually used. If searches do not resolve it,
write exactly `The purpose is unknown.` Keep the search/evidence trail separately.
The curator must check descriptions against cited evidence and escalate repeated
low-quality or unsupported Luna results to a stronger model, such as Terra, rather
than accepting filler.


The output JSON conforms to `CLUES_schema.json` and is a flat top-level array of records. A typical record looks like:

```json
{
    "UUID": "f8083535-849e-531c-c594-30f1f86a4ea5",
    "company": "Unknown",
    "UUID_name": "Unknown",
    "UUID_purpose": "The purpose is unknown.",
    "UUID_usage_array": [ "GATT Service" ],
    "evidence_array": [
        {
            "description": "Found in decompiled DEX of com.dexcom.stelo v2.1.0.2972 (XAPK 'Stelo by Dexcom_2.1.0.2972_APKPure.xapk'). Referenced in BluetoothGattService construction.",
            "submitter": "Claude (Opus 5.5)"
        }
    ],
    "android_info_array": [
        {
            "package_id": "com.dexcom.stelo",
            "version_code": 2972,
            "version_name": "2.1.0.2972",
            "package_path": "/Users/user/Downloads/DexcomStelo/Stelo by Dexcom_2.1.0.2972_APKPure.xapk",
            "description": "Detected by apk-clues-extract scan; usage 'GATT Service'."
        }
    ]
}
```

Characteristics carry `parent_UUID` only when the parent service is supported by a specific service-to-characteristic relationship, such as a characteristic lookup on the service object. A service and characteristic appearing in the same file or APK is not sufficient evidence. Preserve existing reviewed parent fields when merging; investigate conflicting proposals rather than overwriting them.

**Role review for Luna, Haiku, and other agents:** Trace the exact UUID through its fully qualified declaring class, aliases, and argument positions to the typed Bluetooth operation. For an SDK constructor or helper, match each call-site argument to the corresponding callee parameter and follow that parameter to its assigned field or GATT sink; do not guess argument roles from adjacent constants or the order of declarations. In nested calls such as `getCharacteristic(getService(Service.PROXIMITY), Characteristic.INSTANCE_ID)`, the inner argument identifies the service, not the outer characteristic. For obfuscated static helpers, verify the exact callee and argument at each call: in `q.a(serviceUuid)` followed by `n.a(service, characteristicUuid)`, the second UUID is not passed to `q.a`; inspect `n.a` and its return type before assigning the role. Identically named members in different classes are distinct; an unqualified name match alone does not prove a role. Cite both the call site and the callee/typed sink. If binding, overload, or source coverage remains ambiguous, mark that role unconfirmed. Before handing off retained records, validate every role against the exact `UUID_usage_array_item` enum in `CLUES_schema.json`: use `GATT Service` and `GATT Characteristic`, never `Service` or `Characteristic`; run the CLUES schema validator on the merge-ready output.

Treat simultaneous GATT Service and GATT Characteristic roles for a **literal UUID** as an exceptional claim: require independent source evidence for each role and identify the APK/device context for each. Do not infer it by combining a reviewed role with an old heuristic or an unsupported earlier claim; investigate and record those claims separately. Different devices may legitimately use the same UUID in different roles, and a UUID pattern may intentionally match distinct service and characteristic values. Never erase a genuinely supported earlier context just because a later APK uses a different role. Only assign a global parent when the evidence supports it across the represented characteristic contexts. If even one APK binds the characteristic to different parents, return null and record the separate bindings as context-specific evidence.

Source review must distinguish GATT from RFCOMM/SPP and unrelated UUID-shaped identifiers. The current CLUES usage schema does not include GATT descriptors: verify descriptor-shaped values against the actual GATT path and do not emit them as characteristics. In Creditcall receipt classes, processor identifiers use short fields that can collide with unrelated GATT fields: verify the declaring class and exact dataflow, including older APKs, before accepting or correcting such entries. A generic `getService` call is not sufficient: confirm the owner and a Bluetooth GATT receiver. BuildConfig hotel and location IDs without independent BLE use are not GATT UUIDs. App event-log group identifiers can also look like UUIDs: for example, BuildingLink `*_GROUP_UUID` constants map delivery and package-concierge event groups, not Bluetooth profiles. Trace those constants through their actual consumers; reject that exact non-Bluetooth observation while preserving any independently verified use of the same value elsewhere. The extractor may still emit RFCOMM-only values as weak file-level defaults, so inspect their actual dataflow before accepting them. For example, Zeemote JS1 controller discovery passes a ParcelUuid into createRfcommSocketToServiceRecord; that is an SDP service rather than a GATT service.

A UUID used only in `ScanFilter.setServiceUuid`, `ScanFilter.setServiceData`, `AdvertiseData.Builder.addServiceUuid`, advertised-service matching, or advertisement parsing is an advertising identifier; that alone does not establish that a GATT service exists on the device. Record advertisement use when supported, and require a typed GATT service lookup, discovery, construction, or equivalent evidence before confirming a GATT Service role. Do not infer a characteristic parent from the advertisement. For `ScanFilter.Builder.setServiceUuid(serviceUuid, uuidMask)`, trace aliases and argument positions: only the first argument is the service UUID; the optional second argument is a bitmask and its appearance there is not evidence of a GATT or advertisement UUID. Reject a mask-only observation in that source context, even when an extractor labels it as a service; do not globally exclude the value if an independent source uses it as an actual UUID.

When an app or its native bridge reports discovered GATT services, trace the exact value to a typed lookup or to a discovered `BluetoothGattService` instance. In Glooko’s Mallya profile, `BioCorpDeviceSpecification.getServiceUUIDs` seeds its result with the configured `0xEFA1` advertisement identifier before appending actual discovered services. The scan filter and parser support `Advertisement`. Review the device’s GATT evidence independently before adding `GATT Service`.

Search UUID literals case-insensitively during source review. Before concluding that a UUID is absent, check its full and short Bluetooth-base forms, relevant unhyphenated forms, and any JADX temporary-variable aliases; uppercase hexadecimal in source is common. When a UUID literal has malformed groups, verify the exact DEX instruction and the application’s target SDK before normalizing it. Android compatibility parsing can differ by target SDK. In the reviewed WARMIE24 APK, the legacy parser treats the extra leading zero in the third group as numerically unchanged. Retain the original literal, the runtime interpretation, and the typed Bluetooth use.

When JADX reports errors or omits a relevant method body, inspect the exact APK's DEX or smali before concluding that a UUID or field has no consumers. Search every `classes*.dex` for the UUID, its field aliases, and the relevant method instructions, then trace the resolved value to the typed Bluetooth operation and consumer. JADX may recover declarations while hiding coroutine or callback bodies. Record the APK hash and coverage; missing split APKs or native code still limit an absence claim. Do not infer a function from an obfuscated field name alone.

Follow lowered Kotlin UUID aliases and feature maps into typed GATT lookups before accepting a role guessed from a nearby service name. The extractor has narrowly source-gated rules for the Kryo Ooler service/characteristic Pair map, the Illuminati SpotModel characteristic map, and SunRADON characteristic getters. Those mappings establish the reviewed app's use; keep firmware-dependent or otherwise conflicting parents app-specific rather than asserting a universal parent. The Riddell configuration writer likewise traces named fields through its typed characteristic lookup. Scoped exclusions cover credential payloads, menu and venue keys, development accounts, messaging and advertising identifiers, and OAuth client identifiers. Direct GATT use still takes precedence; keep exclusions tied to the exact source context.

Zimi's `life.zimi.domain.util.DomainConstants` mixes BLE byte constants with device-template IDs. The extractor suppresses only unreferenced `*TemplateId` string fields from that exact class; a separate literal, field use, or GATT role preserves the candidate. An exact-APK DEX audit confirmed the eight previously emitted template constants had no executable references, even though the partial JADX archive contains unrelated BLE constants nearby.

When the extractor attributes a finding to a managed assembly, review its ILSpy-decompiled C# and relevant BLE call sites; a search of the JADX Java tree cannot establish whether that managed UUID is absent. Identify the source assembly and preserve the decompiled evidence alongside the external review artifact.

For each AndroZoo observation, derive the relative APK and archive paths from the exact APK inventory or the verified source file, never from the reviewer's assigned shard range. Check that the package, SHA-256 and shard directory match the actual corpus path; where the corpus is sharded by SHA prefix, flag any mismatch and verify it against the inventory. Audit review artifacts as well as CLUES before merge, and correct every occurrence while retaining the original decision and evidence.

For large reviews, index normalized CLUES UUIDs and group observations by exact APK SHA-256 in one pass; join candidates using sets or indexed lookups instead of comparing every observation against every record. Walk each evidence tree once per snapshot, not once per observation. For database cross-checks, inspect the query plan: normalizing a UUID column inside a batched WHERE clause can cause a full table or index scan for every batch. Prefer an indexed canonical column or a single read-only aggregate scan joined to the candidate set. Group repeated SDK reviews only when relevant source and call-site hashes match, retaining separate APK metadata and coverage limits. Preserve detailed evidence and checkpointing; performance shortcuts must not weaken semantic review.

For each service/characteristic pair, verify the complete chain from both exact UUID literals through their declared fields, obfuscated aliases, call arguments and receiver objects to the typed Bluetooth operation. Do not cite a nearby service or group merely because it has similar names or adjacent lines; confirm that the cited field resolves to the specific UUID and that the same service instance receives the specific characteristic lookup. When a condition or version switch selects a service and characteristic, evaluate both arguments together for each reachable branch; never combine values from mutually exclusive branches. Check repeated predicates in an if/else-if chain: an earlier identical condition can make the later branch unreachable, so do not credit the shadowed branch as an active role, parent, or purpose without an independent reachable path. A helper accepting or storing a service UUID does not prove a parent: follow its argument into the eventual Bluetooth operation, because a later wrapper may discard the service and look up or subscribe to the characteristic by UUID alone. In that case retain the supported characteristic role, but hold the parent and any service role that has no independent typed use. If discovery code combines service UUIDs and characteristic UUIDs into the same untyped list or string, a later membership check cannot establish which GATT role the matched value had, even if its field or destination is named service. Trace the exact value to a typed service or characteristic operation, or hold its GATT role; a separately traced scan-record UUID can still establish Advertisement. A loop that copies all discovered characteristics into a map proves only how present children would be stored; a separately declared UUID and label do not prove that child exists in that service. Require a specific key lookup, membership requirement, typed operation, or independent device inventory for that exact UUID. When a characteristic is a configurable data slot, describe its configurable function instead of assigning the sensor or measurement from a single default channel map; check the protocol and device-specific configuration for alternate mappings. Check every call site for additional version-specific parents, and preserve those mappings as scoped evidence rather than asserting one universal parent. Record the relevant field assignments and call-site lines in the external artifact. If a citation maps to another service or the chain cannot be resolved, hold that observation and re-review the affected group rather than carrying its proposed parent forward.

Before merging a source review, mechanically validate every detailed citation against the exact APK's extracted archive: the relative source file must exist, every cited line and range must be within that file, and the cited code must support the stated role or parent. Correct path-joining errors and cross-APK or decompiler-name mixups; re-review any finding whose evidence cannot be verified. Keep these detailed citations in the external review artifact.

Join review decisions to the current CLUES records by normalized UUID and exact observing APK, never by list position: sorting and earlier merges can reorder records. If a normalized UUID maps to multiple records, disambiguate the actual SDK or device context from evidence; do not apply a role or parent to an arbitrary match.

For example:

```json
{
    "UUID": "f8083536-849e-531c-c594-30f1f86a4ea5",
    "company": "Unknown",
    "UUID_name": "Unknown",
    "UUID_purpose": "The purpose is unknown.",
    "UUID_usage_array": [ "GATT Characteristic" ],
    "parent_UUID": "f8083535-849e-531c-c594-30f1f86a4ea5",
    "evidence_array": [ ... ],
    "android_info_array": [ ... ]
}
```

Extractor company and name values are provisional. The required second-stage review establishes ownership using exact UUID source use and device/SDK context; an app store listing or package name alone does not prove ownership. Withhold candidates whose company or Bluetooth role remains unestablished.

## Storage layout — single file or 16 hex-bucket shards

Once `data/CLUES_data_LLM_Android_APK_search.json` grows past ~100 MB it stops being a useful single file: git diffs become unreviewable, editors hang loading it, and GitHub rejects pushes that contain it (100 MB hard cap, no LFS). The skill solves this by sharding the output across 16 files named after the first hex character of each record's `UUID`:

```
data/CLUES_data_LLM_Android_APK_search_0.json    # UUIDs starting with "0"
data/CLUES_data_LLM_Android_APK_search_1.json    # UUIDs starting with "1"
…
data/CLUES_data_LLM_Android_APK_search_f.json    # UUIDs starting with "f"
```

The split is **storage only** — the global `(company, UUID_purpose, UUID)` sort order is preserved across the combined dataset; shards just hold contiguous slices of that order. Whether a given file is sharded or single-file is decided **exclusively by `CLUES_Schema/scripts/SortCLUES.py`** (via its `SPLIT_FILES` allowlist). Every script in this skill (`extract_clues.py`, all Phase 2–6 helpers) calls `clues_io.load_clues(path)` / `clues_io.save_clues(data, path)` — those helpers transparently read either form and **preserve whatever layout they find on disk** when writing back. No script in this skill ever decides to split or un-split on its own.

Implications:

- **For the agent.** Always pass the *unsplit base path* (`data/CLUES_data_LLM_Android_APK_search.json`) to every CLI in this skill, regardless of which form is actually on disk. The loaders DTRT. Never hand-edit individual shards — use the helper scripts or write your edits through `save_clues`, otherwise the next post-flight sort will reorder records across shard boundaries and your hand-edits may end up in a different shard than expected.
- **For schema validation.** `check-jsonschema` doesn't transparently combine shards. Glob the file pattern when the output is split: `data/CLUES_data_LLM_Android_APK_search_*.json` (see the [Validation](#validation) section below). The pattern works for either form because globs match the single-file basename too when no shards exist.
- **For child characteristics whose parent service has a UUID starting with a different hex letter.** The child still carries `parent_UUID`, but the parent's record lives in a different shard. This is intentional — the alternative (moving children to follow parents) would defeat the by-UUID bucketing and make `load_clues` non-trivial. Consumers that want parent/child pairing should follow `parent_UUID` after loading the combined dataset.
- **For Phase 6 self-improvement.** Record reviewed SDK identity indicators in the catalog and keep false-positive decisions source-scoped; do not automatically alter global UUID or company caches.

## Resuming across sessions — the processing ledger (START HERE for "continue where we left off")

Weekly top-up runs must survive a **cold start**: a brand-new session with no memory, no
transcript, no context. That is handled by a **ledger stored beside the APKs**, not in a
session. Nothing about resumption depends on remembering a previous run.

```
<apk-repo>/.clues_ledger/
    README.md       self-describing: what this is + the exact resume commands
    ledger.jsonl    APPEND-ONLY event log — the source of truth
    state.json      derived rollup (safe to delete; rebuild with `rollup`)
```

One ledger per APK repository, so the AndroZoo and BLUUID corpora are tracked separately:

```bash
SK=<this skill dir>
python3 $SK/scripts/clues_ledger.py status --repo /media/user/android/AndroZoo
python3 $SK/scripts/clues_ledger.py status --repo /media/user/android/__BLUUID_APKS
```

`status` prints an ok / pending / failed / refused / skipped / untouched matrix for every
phase, so a fresh agent learns the state of the world in one command. `.clues_ledger/README.md`
restates the resume recipe *inside the repository*, which is what makes this work when the
agent has no idea the skill exists yet.

### The weekly top-up loop

```bash
REPO=/media/user/android/AndroZoo
L="python3 $SK/scripts/clues_ledger.py"

$L scan   --repo "$REPO"                              # register APKs added since last time
$L status --repo "$REPO"                              # what is left
$L next   --repo "$REPO" --phase 1 --limit 20 > batch.tsv

# phase 1 (offline Python, no LLM) on JUST those 20 — never the whole corpus. It writes a
# fresh STAGING file, not the dataset, so phase 1-review can correct it before the merge.
cut -f3 batch.tsv | sed "s|^|$REPO/|" > batch_paths.txt
python3 $SK/scripts/extract_clues.py $(cat batch_paths.txt) \
    --output /tmp/batch.json --parallel 20
while read sha pkg path; do
  $L record --repo "$REPO" --apk "$sha" --phase 1 --status ok
done < batch.tsv

# phase 1-review: one Haiku sub-agent per APK checks its records against its source
python3 $SK/scripts/plan_agent_work.py --review-file /tmp/batch.json --out review_q.json
python3 $SK/scripts/run_unit_agents.py --queue review_q.json --results-dir review_results \
    --apk-host local --apk-roots "$REPO" --ledger-repo "$REPO"
python3 $SK/scripts/apply_source_review.py /tmp/batch.json review_results \
    --out /tmp/batch.reviewed.json
# the curator reads /tmp/batch.reviewed.review_report.md, then the reviewed records merge:
python3 <CLUES_Schema>/scripts/merge_clues.py /tmp/batch.reviewed.json \
    --target data/CLUES_data_LLM_Android_APK_search.json

# LLM phases 2-5: one sub-agent per work unit
python3 $SK/scripts/plan_agent_work.py --target data/CLUES_data_LLM_Android_APK_search.json \
    --session-file /tmp/batch.reviewed.json --out q.json
python3 $SK/scripts/run_unit_agents.py --queue q.json --results-dir results \
    --apk-host local --apk-roots "$REPO" --max-parallel 12 --deadline-minutes 50
# ...record each completed unit's phase, then apply its results (apply_*.py)
```

Because phase 1 writes a per-batch staging file here, the ledger (not the extractor's
`<output>.processed.json` checkpoint beside the dataset) is what records which APKs are done.

`next` sorts by SHA256, so successive batches never overlap even across machines, and a
half-finished batch simply reappears next time (its phase rows are still `pending`).

### What is and is not per-APK

Record phases 4, 5-shared and 6 with `--scope batch`, not per APK. Their evidence spans
multiple APKs — a shared-SDK cluster only becomes visible once >=3 unrelated apps carry the
same UUID — so they cannot complete while looking at one APK. Run them at a batch boundary.
Phases 1, 1-review, 2, 3 and 5-local are genuinely per-APK.

### Why append-only

Phase work runs as many parallel `claude -p` sub-agents across more than one host. One
self-contained JSON line per event is safe under concurrent writers; rewriting a single
state document is not. `state.json` is only a cache — delete it and run `rollup`.

## Sub-agent architecture for phases 1-review and 2-6 (read before running any LLM phase)

Phases 1-review and 2-6 are LLM-driven. They **must not** run as one long inline loop: evidence
from one APK bleeds into the reasoning about the next (attention dilution), and the
orchestrator's context fills with decompiled Java it will never need again.

Instead the orchestrator **dispatches one sub-agent per work unit**. A sub-agent
receives a self-contained brief and returns a small structured result. It never loads
the canonical corpus.

### Unit granularity is a correctness constraint

"One sub-agent per APK" is the right shape for *APK-scoped* work, but two phases are
inherently cross-APK and cannot be expressed that way:

| Unit | Phases | Why this unit |
| --- | --- | --- |
| `review` | 1-review | One APK build's Phase-1 records, checked against that build's own decompiled source. A UUID's role and parent hold only within one APK's code, so a record with several hosts is reviewed once per host. Split into `review:<pkg>@<sha8>#NofM` above 50 records; the chunks share one staged source tree. See [Phase 1-review](#phase-1-review--check-each-apks-phase-1-records-against-its-source). |
| `apk` | 2, 3, 5-local | All APK-scoped work for one APK in one agent: its company, its re-download URL, and any Unknown UUID whose **only** host is that APK. Split into `apk:<pkg>#NofM` chunks above 25 Unknown UUIDs. |
| `cluster` | 4 | Phase 4 identifies a UUID family shared by **>=3 unrelated apps**. The evidence *is* the cross-app sharing, so a per-APK agent cannot see it. The cluster is the smallest correct unit. |
| `uuid` | 5-shared | A still-Unknown UUID observed in several apps — likewise not attributable to one APK. |
| `session` | 6 | Aggregate by nature (it patches `extract_clues.py` from the run's lessons). Runs in the orchestrator, not a sub-agent. |

### Configuration — `config/agent_config.yaml`

Model choice, refusal fallback, per-unit parallelism and phase enablement all live in
that one file. Inspect the resolved configuration with:

```bash
python3 .../scripts/agent_config.py
```

It defines `agents.primary` and `agents.fallback`, `refusal.patterns` + `refusal.marker`,
`units.<type>.max_parallel`, and `phases.<n>.enabled`. Point the skill at a non-Claude
model by adding a `backends:` entry of `kind: external_command` (a `codex-cli` and a
`gpt-cli` example ship in the file) and setting `agents.primary.backend` to it.

**Sub-agents are `claude -p` subprocesses, not in-process Agent-tool calls.** That is a
deliberate choice, and it is what makes exact control possible:

| Need | Mechanism |
| --- | --- |
| exact model, not a family | `--model claude-opus-5` (full ids *and* the `opus`/`sonnet`/`haiku` aliases are accepted) |
| per-unit reasoning effort | `--effort max` |
| genuinely fresh context per unit | a new process per unit — nothing leaks between APKs |
| non-Claude backends | swap `command` (a `codex-cli` and a `gpt-cli` example ship in the config) |

**Always pass `--model` explicitly.** Claude Code can transparently fall back from Opus
to Sonnet once an Opus usage threshold is crossed, so an inherited default would silently
run some units on a different model and make results non-comparable.

**Distinguish a refusal from an infrastructure failure.** A rate-limited `claude -p` inner
can exit rc=0 carrying `is_error: true` / `api_error_status: 429`, which looks like a
successful-but-empty unit. `backends.<name>.error_markers` catches those and retries on the
*same* agent; only a `refusal.patterns` match triggers the fallback agent.

### Orchestrator loop

```bash
# 1. plan — loads the 150 MB corpus ONCE, emits bounded per-unit briefs
python3 .../scripts/plan_agent_work.py \
    --target data/CLUES_data_LLM_Android_APK_search.json \
    --session-file "$SESSION" --out work_queue.json

# 2. dispatch — one sub-agent per unit, honouring units.<type>.max_parallel
# 3. collect — each agent returns a mapping in the shape its apply_*.py expects
# 4. apply   — apply_company_enrichment / apply_sdk_identification / apply_uuid_name_resolution
# 5. merge   — new records land via merge_clues.py (never by an agent reading shards)
python3 CLUES_Schema/scripts/merge_clues.py NEW.json \
    --target data/CLUES_data_LLM_Android_APK_search.json --report merge_report.json
```

**Credit each result to the model that produced it.** `run_unit_agents.py` starts every sub-agent with `APK_CLUES_SUBMITTER` set to its model's label and stamps each result file with `_model_used` and `_submitter`. Both name the model that actually answered, read from the `modelUsage` block of the `claude -p` envelope (the entry with the most output tokens), so a refusal fallback or a silent Opus→Sonnet downgrade is credited correctly. Apply results under their own label, not yours: group them by `_submitter` and prefix each group's `apply_*.py` command with it, e.g. `APK_CLUES_SUBMITTER="Claude (Opus 5)" python3 …/apply_uuid_name_resolution.py CLUES.json mapping.json`.

`plan_agent_work.py` delegates unit discovery to the existing `list_*.py` scripts, so
the queue always matches what the `apply_*.py` scripts consume. Briefs are capped:
`host_packages` is trimmed to the 8 smallest (with the true total retained as
`host_packages_total`), because a widely-shared UUID otherwise dragged ~85 KB of host
records into a single brief.

### Refusal protocol

1. Match each sub-agent result against `refusal.patterns`
   (`agent_config.py --check-refusal FILE` exits 1 on a match).
2. On a match, write `refusal.marker` verbatim into the transcript **and** the run
   report, together with the `unit_id`, so it is greppable afterwards.
3. Retry that unit under `agents.fallback`, up to `refusal.max_fallback_attempts`.
4. If `refusal.sticky` is true (the default), every later unit in the run also uses the
   fallback agent.
5. A unit still refused after fallback is recorded as `status: refused` and skipped —
   never silently dropped.

## Phase 1-review — check each APK's Phase-1 records against its source

Phase 1 is regex plus naming heuristics, and its first pass is often wrong in ways only the
code shows. Codex's GPT-6 Luna source audits of AndroZoo shards 00–03 (October 2026) found
these classes of error, all of which Phase 1-review checks:
- non-Bluetooth IDs emitted as GATT UUIDs: App Center, New Relic and OneSignal IDs, OAuth
  client IDs, signing keys, login and catalog IDs;
- iBeacon/AltBeacon Region UUIDs and RFCOMM UUIDs emitted as GATT services;
- whole families of characteristics labelled as services;
- parents guessed from numbering or from sitting in the same file;
- a shared 16-bit UUID attributed to the wrong SDK vendor.

Phase 1-review dispatches one sub-agent per APK build. The sub-agent is given that APK's Phase-1
candidates and its jadx tree as working directory, and re-derives each UUID's verdict, role,
parent, name and SDK from the code.

**Model: Haiku 5.5 at max effort, with Sonnet 5.5 max as fallback** (`units.review` in
`config/agent_config.yaml`). On 2026-11-01 both models reviewed 15 shard-03 APKs (179
records; 87 carried a Luna source decision):
- Haiku matched Sonnet on every Luna-labelled decision: all 28 non-GATT records rejected
  (Haiku left 1 as "Unconfirmed"), 40/40 roles, 24/24 parents and 25/25 first-pass role errors
  fixed. Neither asserted a wrong role or parent.
- Haiku cost $0.42/APK against $1.48 for Sonnet, with a median of about 6 minutes per APK.
- Where they differed, Haiku abstained and Sonnet assigned naming-only roles.
- Both found source-proven roles and parents that Luna had withheld; spot checks confirmed them.

Full results are in `~/Downloads/AndroZoo_CLUES_model_experiment_20261101/RESULTS.md`. Change the
review prompt (`REVIEW_PROMPT` in `run_unit_agents.py`) only with a re-test like that one.

### When to run it

Right after Phase 1 and **before anything merges into the dataset** or reaches phases 2–5,
because it can drop records and change their roles. Point it at a Phase-1 file that holds just
this batch's records: a fresh `--output` staging file, as in [the weekly top-up
loop](#the-weekly-top-up-loop), or an `--session-output`. The review corrects the batch's
records. `merge_clues.py` appends new UUIDs verbatim but only unions arrays into UUIDs already
in the dataset, so it does not rewrite records that are already there.

### Step 1R.1 — plan one unit per APK build

```bash
python3 $SK/scripts/plan_agent_work.py --review-file /tmp/batch.json --out review_q.json
```

With `--review-file` the planner builds only review units: one per `package_path`, chunked
above `units.review.max_candidates_per_unit` (50). `--scope-packages` and `--limit` work as
for the other phases.

### Step 1R.2 — dispatch

```bash
# on the corpus box, where the APKs and their jadx archives are (jadx must be on PATH there):
PATH=$HOME/.local/bin:$PATH python3 $SK/scripts/run_unit_agents.py --queue review_q.json \
    --results-dir review_results --apk-host local --apk-roots /media/user/8TB_APKs \
    --ledger-repo <APK repo>
# from another machine: the driver copies each tree over ssh into --review-workdir
python3 $SK/scripts/run_unit_agents.py --queue review_q.json --results-dir review_results \
    --apk-host user@<apk-host> --apk-roots /media/user/8TB_APKs
```

- **Source staging.** Each tree comes from the APK's predecompiled entry. An archive is unpacked;
  a directory entry is used in place and never deleted. Without an entry, the tree comes from a
  live `jadx --no-res --no-debug-info` run, which may be partial. The tree lands in
  `--review-workdir` (default `$TMPDIR/clues_review`; keep it on an SSD) and is removed after the
  APK's last unit, unless `--keep-review-sources` is set. The result's `_sources` records where
  the tree came from.
- **Read-only agent.** The `claude-cli-review` backend allows `Read`, `Grep`, `Glob` and
  `grep`/`rg`/`wc`/`ls` through Bash. It has no web access and no edit tools, because the
  decompiled source is untrusted input.
- **Validation, repair, escalation.** An answer must return every candidate exactly once, with
  an allowed `verdict` and `role_basis`. An unusable answer gets one repair turn in the same
  session (`--resume`, which reuses the cached context). If it is still unusable, the unit runs
  fresh on the fallback agent. If that also fails, the unit is recorded as `no_json` and retried
  on the next run. A refusal goes straight to the fallback agent. Review units keep their own
  refusal flag, separate from the Opus phases.
- **Time and cost.** `units.review.timeout_s` is 3600 s; the largest experiment unit, 47
  records, took 18 minutes. Expect about $0.42 and 6 minutes per APK on Haiku, with
  `max_parallel` 6. Each result carries `_cost_usd` and its `_attempts`.
- **Ledger.** Each APK is recorded as phase `1-review`. A chunked APK is marked `ok` only when
  all of its chunks are.

### Step 1R.3 — apply into a new file, read the report, merge

```bash
python3 $SK/scripts/apply_source_review.py /tmp/batch.json review_results \
    --out /tmp/batch.reviewed.json
```

The input is never modified. The script writes four files:
- `/tmp/batch.reviewed.json`: the reviewed records;
- `…review_report.md`: every change and its reason, with the agent's file:line citations;
- `…review_rejected.json`: the dropped records;
- `…review_names.<model>.json`: the name and company proposals.

The rules, per APK build and UUID:

| Agent verdict | Effect |
| --- | --- |
| `Not Bluetooth` / `Other Bluetooth` | That build's `android_info_array` row and its Phase-1 evidence line are removed. A record with no host left goes to the rejected sidecar. |
| GATT role with `role_basis` `direct_use` / `sdk_wrapper_flow` | `UUID_usage_array` becomes the union of confirmed roles, plus the old roles if some host was not reviewed. Keep the functional `UUID_purpose` independent of the role. |
| GATT role that is only `naming_only`/`none`, or `Unconfirmed` | The extractor's role is kept, and a "role not confirmed" evidence entry is added. |
| `parent_UUID` | Set only from a source-shown binding. Removed when the APKs disagree, when the record is no longer a characteristic, and when a full review did not confirm the extractor's parent. |
| `UUID_name`, `sdk_or_company` | Not applied. They become proposals; see below. |

Each reviewed host gets one short, citation-free evidence sentence. It is credited to the model
that reviewed it (the result's `_submitter`, for example `Claude (Haiku 5.5)`).

Before merging, the curator reads the report. Two parts need a human decision:
- **Rejected records.** These include ScanFilter-only service UUIDs, which are `Other Bluetooth`
  under this policy (Luna's too). Keep one by hand, with usage `Advertisement`, if the
  advertised UUID is worth recording.
- **Name and company proposals.** Following the keep-or-drop rule for names and companies,
  keep a model's proposals with
  `APK_CLUES_SUBMITTER="<that model's label>" python3 $SK/scripts/apply_uuid_name_resolution.py /tmp/batch.reviewed.json <its proposals file>`.
  They have `cache_in_sdk_table: false`, so one APK's names do not enter `KNOWN_SDK_UUIDS`.

The report's last section lists GATT UUIDs that agents saw but Phase 1 missed. They are not
added; treat them as Phase 6 material for improving `extract_clues.py`. Then merge with
`merge_clues.py`, and re-validate the schema (see [Validation](#validation)).

## Phase 2 — web-enrichment of "(inferred from package id)" records

The static extractor (Phase 1) produces the strongest `company` value it can without a network. When neither `KNOWN_VENDOR_PACKAGES` nor a `member_uuids.yaml` overlap fires, the field falls back to a capitalized package component plus the marker `(inferred from package id)`. **In-APK strings are almost never enough to identify the publisher** — they describe the *product* or the *device family*, not the *developer account*. Example: `com.tntkhang.gtswatchface`. The APK contains zero strings mentioning the publisher; the closest in-APK hint is `amazfitwf-46c6d.firebaseio.com` (just says "Amazfit watch face" — the product). Only a web search of the package id reliably resolves the publisher (it returns Play Store / AppBrain / APKPure listings consistently crediting "SmartWatchCenter").

Phase 2 is a Claude Code agent loop that automates this lookup. The two helper scripts in `scripts/` make it a 3-step recipe — any agent with `WebSearch` plus the standard read/write/bash tools can run it without further code:

### Step 2.1 — list which packages still need enrichment

```bash
python3 /Users/user/.claude/skills/apk-clues-extract/scripts/list_inferred_companies.py \
    /path/to/CLUES_data_LLM_Android_APK_search.json
```

Stdout is a JSON document with two keys: `needs_enrichment` (a list of `{package_id, current_company, record_count}` for packages still tagged `(inferred from package id)`) and `already_resolved` (a list of package_ids that already have a curated company). Records the agent should focus on are the ones in `needs_enrichment`, sorted by `record_count` so high-impact packages go first.

### Step 2.2 — bulk-scrape the Play Store first

For most public apps, the publisher is in plain HTML on `play.google.com/store/apps/details?id=<package>`. There's a helper that scrapes that page (`<meta itemprop="author">` / JSON-LD `"author":{...,"name":"..."}` / `/store/apps/dev?id=...` patterns) for many package_ids in one shot:

```bash
python3 /Users/user/.claude/skills/apk-clues-extract/scripts/list_inferred_companies.py CLUES.json \
    | jq -r '.needs_enrichment[].package_id' \
    | python3 /Users/user/.claude/skills/apk-clues-extract/scripts/scrape_play_store_companies.py \
    > /tmp/scrape_mapping.json
```

Stdout is a flat `{package_id: company_name}` object — feed it straight to `apply_company_enrichment.py` (Step 2.3). Stderr reports per-package status (`ok` / `unreachable` / `not_listed` / `no_author_field`).

For packages the scraper couldn't resolve (typically: removed from Play Store, region-locked, never published publicly), fall back to a free-form WebSearch per the next paragraph.

### Step 2.2b — web-search any package_ids the scraper couldn't resolve

For each `package_id` in `needs_enrichment`, the agent should call `WebSearch` with a query like:

```
<package_id> developer publisher android app
```

and read the top 5–10 results. Reliable signals, in order of preference:

1. **Play Store listing** (`play.google.com/store/apps/details?id=<package_id>`) — the "developer" attribution is authoritative.
2. **AppBrain developer page** (`appbrain.com/dev/<DeveloperName>/`) — usually titles itself with the dev account name.
3. **APKPure / APKCombo / APKamp** — explicit "App by <Publisher>" lines in the page body.
4. **Microsoft 365 / Capterra / LinkedIn** — useful when the publisher rebranded (e.g. "Witco de MONBUILDING &CO" on Microsoft 365 disambiguates the rebrand history).

Special cases the agent should handle:

- **Rebrand history.** If the search results show a name change (`MonBuilding → Witco`, `St. Jude Medical → Abbott`, etc.), record the *current* legal name and the SIG-style `"<Current> (formerly <Old>)"` form so the value lines up with how Bluetooth SIG names absorbed members. Cross-check by also searching the old name to confirm it's the same legal entity.
- **White-label / customer-specific packages.** `com.monbuilding.app.legende` is a white-labeled instance of the Witco platform for the *Legende* building — the BLE UUIDs belong to Witco, not to "Legende". Use the platform publisher, not the customer name. `branded.com.<X>` is another common white-label pattern — `<X>` is the *customer*, and the publisher you want is the white-label-platform vendor (search the white-label vendor's site for a customer list to confirm).
- **Ambiguous results.** A host app publisher is not proof that it owns a bundled SDK, device, or UUID. Trace the exact UUID to its SDK or device context and prefer the company supported by that evidence; if ownership remains ambiguous, keep the observation in the external review inventory and do not merge it.
- **No clear answer.** Leave the package out of the mapping — don't guess. Records stay as `(inferred from package id)` for a future curator.

The output is a single flat JSON object mapping resolved package_ids to confirmed company names, e.g.:

```json
{
    "com.foo.bar":          "Foo Corp",
    "com.legacy.app":       "NewName (formerly OldName)",
    "branded.com.acme":     "Acme Whitelabel Platforms"
}
```

Save it to disk (any path; `/tmp/enrichment.json` is fine).

> **Company-field rule.** Each value must be the **bare company name** — nothing else. Do NOT append country, product line, app name, what BLE is used for, acquisition history, or any other context inside the value. Bad: `"Canon Inc. (Japan) — Camera Connect app; BLE for EOS / PowerShot cameras"`. Good: `"Canon Inc."`. Bad: `"Anki (now Digital Dream Labs)"`. Good: `"Anki"` (use the historically-attributed name; acquisition notes go elsewhere). The lone exceptions are: (a) the `(formerly OldName)` rebrand suffix, which SIG-style member entries also use, and (b) acronyms that are part of the formal name like `(IBV)`. `apply_company_enrichment.py` runs the value through `company_sanitizer.sanitize_for_write` and will auto-strip any other parenthetical / em-dash commentary — appending the stripped text to the record's `evidence_array` and emitting a stderr `[sanitize]` warning — so the data ends up clean either way. The warning means "put it in evidence next time, not in the company field".

### Step 2.3 — apply the mapping

```bash
python3 /Users/user/.claude/skills/apk-clues-extract/scripts/apply_company_enrichment.py \
    /path/to/CLUES_data_LLM_Android_APK_search.json \
    /tmp/enrichment.json
```

This script:

- Replaces `company` on every record whose `android_info_array` references a mapped package — but **only** when the existing value is the `(inferred from package id)` placeholder or `Unknown`. A previously curated value is never overwritten.
- Re-sorts the JSON by UUID for stable diffs and writes it back atomically.
- Prints to stdout a suggested `KNOWN_VENDOR_PACKAGES` diff (one `"<vendor-key>": "<company>",` line per resolved package), keyed by the same first-non-TLD-like component the Phase-1 extractor uses for lookup. The agent should then `Edit` `scripts/extract_clues.py` to paste those lines into the dict — that way every future Phase-1 run hits the table directly and the same package never needs enrichment again. This is the **preferred** outcome over patching records ad hoc; it's reusable and benefits the entire CLUES community.

After applying, re-validate the schema and you're done:

```bash
cd /Users/user/Blue2thprinting/Analysis/CLUES_Schema/
source venv/bin/activate
check-jsonschema --base-uri ./CLUES_schema.json \
    --schemafile ./CLUES_schema.json ./data/CLUES_data_LLM_Android_APK_search.json
```

### Opt-out conditions (Phase 2)

Phase 2 runs by default. Skip it via `--no-phase-2` (or `--phase1-only`) when:

- The user only wants raw extraction (e.g., they're running on a corpus of 1,000+ APKs and will curate companies later). Phase 2 is per-package O(1 web search), which scales linearly with distinct unknown packages — fine for tens, costly for hundreds.
- The CLUES file is going to be reviewed by a human before merge — let the human do the lookups so the citations they leave in commit messages are theirs, not the agent's.
- Some `(inferred from package id)` entries are intentional placeholders pending more APK samples; the user should flag those explicitly so the enrichment loop skips them.

## Phase 3 — add a re-download URL to every record's `evidence_array`

A CLUES record without a re-download URL is hard to reproduce: another researcher who wants to validate a UUID has no way to grab the exact same APK build. Phase 3 closes that gap by finding an apkpure / apkcombo / archive.org / Play Store URL for each `(package_id, version_name)` pair in the output and adding it as a CLUES `evidence_array` item. **Every URL is CLI-verified before commit**, so the JSON never ships a dead link.

Three helpers in `scripts/` make this a 3-step loop, parallel in structure to Phase 2:

### Step 3.1 — list which APK versions still need a URL

```bash
python3 /Users/user/.claude/skills/apk-clues-extract/scripts/list_apk_versions.py \
    /path/to/CLUES_data_LLM_Android_APK_search.json
```

Stdout is a JSON document with `needs_url` (list of `{package_id, version_name, version_code, record_count, company, local_path}`, sorted by record_count so high-impact APKs go first) and `already_has_url` (list of `"<pkg>@<ver>"` keys that already carry an APK-cache URL in their `evidence_array`). The Phase-3 agent should only work on entries in `needs_url`.

### Step 3.2 — find a URL per APK version and CLI-verify

For each `(package_id, version_name)`, the agent should:

1. **Search the web** with a query like:
   ```
   <package_id> <version_name> apkpure OR apkcombo OR apkmirror download
   ```
   Read the top results and extract the canonical apkpure / apkcombo slug from any URL like `https://apkpure.com/<slug>/<package_id>` or `https://apkcombo.com/<slug>/<package_id>/`.

2. **Construct a candidate URL** in this preference order (apkpure.net is the same archive as apkpure.com but is *not* Cloudflare-protected, so CLI-verification works — always use `.net`):
   1. `https://apkpure.net/<slug>/<package_id>/download/<version_name>` — version-specific download page.
   2. `https://apkpure.net/<slug>/<package_id>/versions` — version-history page (use when the exact version isn't archived but the app has ≥2 archived versions).
   3. `https://apkpure.net/<slug>/<package_id>` — canonical app landing (use when the app has only 1 archived version, which makes `/versions` 404).
   4. `https://play.google.com/store/apps/details?id=<package_id>` — Play Store listing (use only when apkpure has no record of the package at all).
   5. `https://archive.org/details/<archived-id>` — Internet Archive entry (use when the APK is on archive.org; rare but those URLs serve direct .apk downloads).

   **Slug-agnostic trick:** apkpure.net resolves any plausible slug as long as the `<package_id>` part is real. `https://apkpure.net/anything/<package_id>` will redirect to the canonical page. So if you can't easily guess the slug, use the package's vendor token as a placeholder — the server will fix it.

3. **CLI-verify** with the bundled script (this is the step the user asked for explicitly — *"after you get the URL, make sure the skill explicitly confirms it can download from that URL"*):

   ```bash
   python3 /Users/user/.claude/skills/apk-clues-extract/scripts/verify_apk_url.py \
       --expect "<version_name or other expected substring>" \
       "<candidate URL>"
   ```

   Stdout is a single JSON line with `status` in `{ok, page_invalid, not_found, bot_blocked, unreachable, http_error}`. Only commit URLs whose status is `ok`. Specifically:

   - **`ok`** — page loads with non-trivial body and (if `--expect` was given) the expected substring appears. **This is the only acceptable status for committing.**
   - **`page_invalid`** — page returned 200 but the body is the ~1KB Cloudflare bot-fingerprint stub, *or* the version substring isn't in the body (meaning the specific version isn't archived even though the slug is correct). Walk back to the `/versions` URL and re-verify.
   - **`not_found`** — 404. Try a different slug, or move to the next preference tier.
   - **`bot_blocked`** — 403/503, typically the canonical `apkpure.com` (not `.net`) host. Switch to `.net` (or another mirror) and retry, OR fall back to Chrome navigation (see below).
   - **`unreachable`** / **`http_error`** — transient or wrong URL.

4. **Chrome-navigation fallback for bot-blocked hosts.** If the only available URL is on a host that bot-blocks CLI clients (`apkpure.com`, `m.apkpure.com`, and a few others all sit behind Cloudflare's `cf-mitigated: challenge`), the agent should fall back to the `mcp__Claude_in_Chrome__navigate` tool: open the URL in the user's Chrome tab and call `mcp__Claude_in_Chrome__get_page_text` to confirm the page renders an app-listing-shaped document (title contains the package name or version, body mentions "Download APK", etc.). Only commit a URL whose Chrome rendering is confirmed.

5. **Build the mapping JSON** as `{"<pkg>@<ver>": {"URL": "...", "verified": "ok", "direct_download": false}}` and save it (any path; `/tmp/url_mapping.json` is fine). `direct_download` should be `true` only when the verifier reported `application/vnd.android.package-archive` (most cache sites are HTML landing pages, not direct .apk URLs — that's the JS-gated download step they hide on purpose).

### Step 3.3 — apply the mapping

```bash
python3 /Users/user/.claude/skills/apk-clues-extract/scripts/apply_apk_url_evidence.py \
    /path/to/CLUES_data_LLM_Android_APK_search.json \
    /tmp/url_mapping.json
```

The script:

- Refuses to commit any mapping entry whose `verified` field isn't `ok` (so the verify gate from Step 3.2 is enforced).
- For every CLUES record whose `android_info_array` contains a mapped `(package_id, version_name)`, appends one `evidence_array` entry with the URL, the verification status, and a default human-readable description. **Idempotent**: if the URL is already present in `evidence_array`, the entry is skipped — safe to re-run.
- Credits the new URL evidence to the mapping entry's `submitter` when it names one, otherwise to this run's label (see `--submitter` above), not to whoever created the record.
- Re-sorts the JSON by UUID and writes back atomically.

Re-validate the schema after applying — the `URL` and `description` fields are both in the CLUES `evidence_array_item` schema, so a clean run should still pass `check-jsonschema`.

### Empirical notes from the May 2026 test run

On the test corpus (Stelo + Lingo + 0000/ + 0001/ folders = 21 distinct APK versions):

- **17 of 21** got version-specific apkpure.net URLs (`/download/<version>`).
- **4 of 21** fell back to the version-history page (`/versions`) because the exact version isn't currently archived on apkpure.net — but the app and other versions are.
- **3 of 21** fell back to the canonical app URL (`apkpure.net/<slug>/<pkg>`) because apkpure had only one archived version (so `/versions` was 404).
- **1 of 21** fell back to the Play Store (`com.mcb.poranki`) — never archived on apkpure.

`apkpure.com` was unreachable from CLI throughout (Cloudflare bot-protection on every request) — `.net` is the workable mirror. `apkcombo.com` works in CLI but its version-specific URLs aren't easily constructible.

## Phase 4 — identify the SDK behind cross-app-shared UUIDs

A common pattern: dozens of unrelated Android apps include the same third-party SDK (Zoom, Firebase, an obscure BLE-device library, …) and that SDK ships BLE constants. To a static scanner those UUIDs look like they belong to whichever host app got processed first — a misattribution that scales badly across a 1,000-APK corpus.

The Phase-1 extractor already mitigates the worst case: when `save_output` sees a UUID present in ≥3 host packages with non-overlapping vendor tokens AND the UUID isn't already in the curated `KNOWN_SDK_UUIDS` table, it sets the record's `company` to `"Unidentified shared SDK (observed in N unrelated host apps — Phase-4 identification needed)"`. That's strictly more honest than picking a random host vendor.

Phase 4 is the agent loop that *identifies* the SDK behind each such cluster and upgrades the records (and seeds the curated table) so subsequent runs short-circuit the identification.

### Step 4.1 — list the clusters that need identification

```bash
python3 /Users/user/.claude/skills/apk-clues-extract/scripts/list_shared_sdk_clusters.py \
    /path/to/CLUES_data_LLM_Android_APK_search.json
```

Stdout JSON has `clusters` (multi-UUID clusters worth a single identification pass) and `single_uuid_outliers` (a UUID that's shared but doesn't cluster with siblings — typically a one-off SDK token, lower-priority). Each cluster carries:

- `uuids`: the UUIDs to identify
- `host_packages`: the apps that contain them (with `local_path` to the APK on disk)
- `uuid_field_names`: any semantic field names that survived merge across host apps (e.g. `LIBRE3_DATA_SERVICE`, `KUBI_SERVICE`)
- `suggested_action`: the recipe below, adapted to this cluster

The agent should work through clusters in size order (biggest cluster = most records improved per identification job).

### Step 4.2 — identify the SDK behind one cluster

Pick the smallest host APK from `host_packages` (smallest `local_path` filesize) and:

1. **Decompile** with jadx (`--no-res --no-debug-info`) — but first run `python3 scripts/predecompiled_cache.py --extract-to <tmpdir> <apk>`: if it prints a directory, that is the APK's pre-decompiled tree (`sources/` inside; treat it as read-only), so skip jadx.
2. **Find the BLE-handling classes.** Grep the decompiled tree for one of the cluster's UUIDs; the file containing the UUID literal is almost always the SDK's BLE class. JADX leaves a comment `/* JADX INFO: compiled from: <OriginalName>.java */` near the top of every file — that's the unobfuscated source filename and it survives ProGuard. Unique-looking class names (`Kubi.java`, `KubiManager.java`, `LibrePatchService.java`, etc.) are the gold signal.
3. **Look at the surrounding package's imports.** If the SDK is a sub-library inside a larger framework (e.g. the Kubi BLE code is *inside* the Zoom Android SDK), that parent framework's package will be imported at the top of the BLE file. `import us.zoom.core.helper.ZMLog` is what told us Kubi shipped via Zoom.
4. **Check resources too.** If the host app uses a UI for the SDK (a "Kubi" checkbox, an "AiDot" toggle), the SDK's brand name will appear in `res/values/strings.xml` or as resource IDs in `R.java`.
5. **Web-search.** With the unique class names and (if needed) one of the unique UUIDs in hand, run `WebSearch` for `"<class name> Android SDK"` / `"<UUID> Bluetooth"` / `"<class name> github"`. The SDK vendor falls out of the first few results.
6. **Web-search again to confirm distribution.** If the SDK ships *inside* a bigger framework, confirm — e.g. `Zoom Android SDK Kubi integration`. This explains why N unrelated apps carry the UUID (they bundle the bigger framework).

### Step 4.3 — reconcile the identification with each observation

**Collision gate:** The legacy helper described below performs UUID-wide replacement. Do not run it against shared CLUES records unless every affected observation has independently been checked for company, role, purpose and parent and the resulting update preserves all distinct contexts. Otherwise prepare a source-scoped proposal for manual review; a shared UUID or SDK package is not proof of common ownership.

Build a mapping JSON keyed by cluster_id:

```json
{
    "c0": {
        "company":    "Revolve Robotics",
        "note":       "Kubi SDK / Zoom Android SDK bundle for the Kubi telepresence robot",
        "uuid_names": { "9145": "SERVO_HORIZONTAL", "9146": "SERVO_VERTICAL", ... },
        "uuids":      [ "9145", "9146", "e001", ... ]
    },
    ...
}
```

> **Company-field rule.** `company` is the **bare company name**. Any descriptive context — product names, what BLE is used for, SDK ancestry, the cluster's blast radius — goes in `note` (recorded in evidence and in KNOWN_SDK_UUIDS for future runs). Don't pack it into `company`. The apply script calls `company_sanitizer.sanitize_for_write` and will auto-strip parenthetical / em-dash commentary, append it to each record's `evidence_array`, and emit a stderr `[sanitize]` warning — the warning means "put it in `note` next time, not in `company`".

Then:

```bash
python3 /Users/user/.claude/skills/apk-clues-extract/scripts/apply_sdk_identification.py \
    /path/to/CLUES_data_LLM_Android_APK_search.json \
    sdk_mapping.json
```

The script:
- Replaces `company` on every record whose UUID is in any mapped cluster
- Upgrades `UUID_name` from "Unknown" when the mapping supplies a curated name
- Adds the SDK-identification note to `evidence_array`
- **Prints a proposed `KNOWN_SDK_UUIDS` diff.** Treat it only as a first-pass review lead. A UUID can be reused by another SDK or product; verify its ownership, role and parent independently in every later context.

### Worked example — Kubi / Zoom

The corpus included 7 unrelated apps (`co.diaz.srvol`, `com.proctur.app222423`, …) all sharing UUIDs `9141, 9142, 9145, 9146, e001, e101, e102, e103, e104, e105, e10a, 2a001800-2803-2801-2800-1d9ff2d5c442`. The cluster detector flagged them; the agent decompiled srvol, found:

- File `bt/c.java` (originally `Kubi.java`, per JADX comment) with `BluetoothGattService` and `BluetoothGattCharacteristic` fields, plus all the cluster's UUID literals.
- File `bt/a.java` (originally `GattInterface.java`) imports `us.zoom.core.helper.ZMLog` and `us.zoom.proguard.hl`.
- `R.java` references `btnKubi`, `chkEnableKubiRobot`, `panelAvailableKubis`.
- 5,679 `us.zoom.*` Java files in the decompiled tree.

Web search of "Zoom Android Kubi integration" returned [Zoom's 2015 announcement](https://blog.zoom.us/product-announcement-kubi-integrates-with-zoom-on-ios-android/) of Kubi telepresence-robot control. Conclusion: the UUIDs belong to **Revolve Robotics** (the Kubi maker); they're seen in 7 unrelated Indian education / LMS apps because those apps all bundle the Zoom Android SDK for video-conferencing.

The Kubi UUIDs are in `KNOWN_SDK_UUIDS` as review leads. A future occurrence still needs source-specific ownership, role, parent and collision review.

### Opt-out conditions (Phase 4)

Phase 4 runs by default. Skip it via `--no-phase-4` (or `--phase1-only`) when:

- The "Unidentified shared SDK" marker is acceptable for a research-only run that won't be merged into the canonical CLUES dataset — curators can identify SDKs later.
- The cluster is a known-bad pattern (e.g. all hosts in the cluster are *all* fork-of-the-same-template apps that genuinely share a private SDK between themselves and a curator says "yes that's intentional, don't normalize it"). The agent should respect that flag.
- The corpus produced an unusually large number of clusters (>10 or so) and the per-cluster decompile + WebSearch budget would dominate wall-clock time. In that case the cluster detector's JSON output is still useful as a to-do list for a later run.

### Opt-out conditions (Phase 3)

Phase 3 runs by default. Skip it via `--no-phase-3` (or `--phase1-only`) when:

- The CLUES file is being merged into a CC-BY-SA dataset where the curator prefers an `archive.org` URL for permanence — third-party APK caches sometimes pull listings after a takedown request, which would silently dead-link the records. For high-stakes records, prefer manually pushing the APK to archive.org and using that URL.
- The APK was obtained from an internal source the user controls (e.g., a private firmware mirror) and a public URL is intentionally absent — the user should annotate the records with that decision rather than have Phase 3 invent a URL.

## Phase 5 — re-investigate UUIDs whose `UUID_name` is still "Unknown"

Phase 1 captures the LHS field name of the assignment that produced each UUID literal — that becomes `UUID_name`. But a lot of UUIDs slip through with `UUID_name: "Unknown"`:

- The literal sits in an obfuscated identifier (jadx leftovers like `f7217p`, `f15558a`, single-letter aliases) that the field-name sanitizer rejects.
- The literal isn't assigned at all — it's a method argument, a return value, an array element, or it lives in an annotation/manifest string.
- The UUID belongs to an identified third-party SDK (e.g. Phase 4 set `company: "Estimote Inc. ..."`) but the SDK constants class was minified out of recognition before the static extractor saw it.

Phase 5 is the agent loop that takes a second pass at these records using context Phase 1 didn't have: the **company** Phase 2/4 just resolved, the **shape of the UUID** (UUID16 vs. UUID128 namespace, OUI-derived suffix, well-known public-SDK patterns), and **public documentation / GitHub** for the identified SDK. Two helpers in `scripts/` make this a 3-step loop, parallel in structure to Phases 2/3/4.

### Step 5.1 — list which UUIDs still need a name

```bash
python3 /Users/user/.claude/skills/apk-clues-extract/scripts/list_unknown_uuid_names.py \
    /path/to/CLUES_data_LLM_Android_APK_search.json \
    --session-file /tmp/run-<corpus>-new-uuids.json
```

The `--session-file` argument is **strongly recommended** when this is part of an end-to-end skill invocation — it constrains the work to UUIDs this run actually added, instead of the entire historical corpus. Omit it only when the user explicitly asks for a full re-investigation pass over all "Unknown" entries.

Stdout JSON has `needs_naming` (list of `{UUID, company, UUID_usage_array, host_packages: [...], parent_UUID?, record_count_in_array}`, sorted by host-app blast radius descending) and `already_named_count`.

### Step 5.2 — investigate each Unknown, in priority order

For each entry in `needs_naming`, the agent should follow this cascade — **stop at the first signal that produces a confident name**, don't run every step:

1. **Public-SDK lookup (cheapest).** If `company` names a public SDK with documented UUIDs (Estimote, Nordic NUS, TI OAD, Microchip ISSC, Tuya/Thingclips, CONTEC SpO2, Skidata MobileFlow, ETI thermalib, …), the SDK's GitHub repo or developer docs almost always has the UUID-to-name mapping. WebSearch for `"<UUID> <SDK name>"` or grep the SDK's public Android repository.
2. **UUID-shape inference.**
   - **UUID16 patterns:** FFAx, FFEx and FFFx values are reused by different vendors; do not infer an owner or semantic name from those numbers alone. 0x18xx and 0x2Axx that escaped the SIG filter often signal a vendor mis-using SIG-reserved ranges and the name follows the SIG convention.
   - **UUID128 OUI suffix:** the last 6 hex chars of a UUID128 base often embed an IEEE OUI (e.g. ASSA ABLOY's `00177a`, Sony's `0917cf`). Search the IEEE OUI registry; if the OUI is known, the UUID is almost certainly that vendor's and the name follows the position within their base.
   - **UUID128 family patterns:** when several UUIDs share a fixed suffix (`-xxxx-xxxx-xxxx-aabbccddeeff`), they're a family from one vendor. If the family has 8–32 members, the first 16 bits of the variable segment usually encode `(service<<8 | characteristic)` — and 0x0000/0x0001 endings suggest the canonical Service+TX/RX trio.
3. **Decompile + grep (most expensive, highest signal).** Pick the smallest `local_path` from `host_packages`, decompile with jadx (`--no-res --no-debug-info -d <tmpdir> <apk>`) — or, if `python3 scripts/predecompiled_cache.py --extract-to <tmpdir> <apk>` prints a directory, use that pre-decompiled tree in place of `<tmpdir>` — and grep the decompiled tree for the UUID literal:
   ```bash
   grep -rln "<uuid>" /tmpdir/sources/ | head -5
   ```
   For each hit, read the surrounding 20 lines. Even when the LHS identifier itself was minified, **nearby comments, string literals, or sibling-field names** will frequently reveal the semantic role (`"Set generator RPM"`, `LOG.d("write to TX_CHAR")`, an adjacent `BluetoothGattCharacteristic.PROPERTY_NOTIFY` constant, etc.). The JADX `compiled from: <Name>.java` comment that survives ProGuard is gold — it gives the SDK's original filename.
4. **Last resort — leave it.** If after all three steps the agent has no confident name, **do NOT guess**. The record stays `UUID_name: "Unknown"` and a future curator with more APK samples or vendor contact can fill it in. Inventing names ("DATA_CHARACTERISTIC_1") is strictly worse than honest Unknown.

### Step 5.3 — apply the mapping

**Collision gate:** The legacy helper may update every occurrence of a UUID. Apply it only after reviewing each affected context and preserving conflicting owners, purposes, roles, and parents; otherwise prepare a source-scoped proposal.

Build a `{UUID: {UUID_name, UUID_purpose?, company?, note?, cache_in_sdk_table?}}` mapping, save to disk (any path; `/tmp/uuid_name_mapping.json` is fine), then apply:

```bash
python3 /Users/user/.claude/skills/apk-clues-extract/scripts/apply_uuid_name_resolution.py \
    /path/to/CLUES_data_LLM_Android_APK_search.json \
    /tmp/uuid_name_mapping.json
```

Set `APK_CLUES_SUBMITTER` to the actual reviewing model before this helper runs. For example, prefix the command with `APK_CLUES_SUBMITTER="GPT-6 Luna"` for Luna-reviewed mappings; do not let a fallback model label miscredit a different worker.

The script:

- Replaces `UUID_name` **only** when the current value is `"Unknown"` — a previously-curated name is never overwritten.
- Replaces `UUID_purpose` when supplied (always — the static-extractor-generated purpose is intentionally low-quality, so a curator's better description wins).
- Replaces `company` when supplied **and** the current value is `"Unknown"` / `(inferred from package id)` / a Phase-4 `Unidentified shared SDK` or `Third-party SDK code (declared in Java package ...)` marker. Curated values are protected. The supplied `company` must be the **bare company name**; commentary belongs in `note` (which becomes an evidence entry) or another evidence entry. `company_sanitizer.sanitize_for_write` auto-strips any parenthetical / em-dash commentary that slips in, emits a stderr `[sanitize]` warning, and tucks the stripped text into a fresh evidence entry — so the data ends up clean even if the mapping wasn't.
- Appends a `"Phase-5 UUID-name resolution: <note>"` evidence entry when `note` is supplied (credited to this run's submitter label, not inherited from the record's earlier evidence).
- Re-sorts the JSON by UUID and writes back atomically.
- **Prints a proposed `KNOWN_SDK_UUIDS` diff** as a review lead only. Each later occurrence still needs source-specific ownership, role, parent and collision review.

Re-validate the schema after applying (`check-jsonschema` — see the Validation section).

### Opt-out conditions (Phase 5)

Phase 5 runs by default. Skip it via `--no-phase-5` (or `--phase1-only`) when:

- The corpus is large (≥500 APKs) and the agent's Phase-5 budget would dominate wall-clock time. Phase 5 is per-Unknown O(decompile + WebSearch); if Phase 1 left 200+ Unknowns, the loop can add 30–90 minutes. A curator can run Phase 5 separately later via `--no-phase-1 --no-phase-2 --no-phase-3 --no-phase-4 ...` (or just by re-invoking these helpers directly).
- The user explicitly wants only the static-extraction names (some compliance / audit workflows require pure regex-derived data with no LLM-inferred fields). In that case `--no-phase-5` plus the Phase-2/3/4 opt-outs gives a fully-deterministic Phase-1-only output.
- The Unknowns are concentrated under an SDK the curator has already decided to identify by hand (e.g. they have non-public vendor docs). The agent should ask before doing redundant work in this case.

## Phase 6 — preserve source-scoped findings for future reviews

Record source-reviewed SDK identities in `config/bt_sdk_catalog.json` using distinctive package, class, or content indicators and citations. A match identifies a library for grouping and review only: it does **not** establish a UUID's owner, GATT role, parent, device, or exclusivity. SDK code may contain vendor-specific extensions, shared examples, and reused short UUIDs. Trace each observation to typed use in its exact APK and device context; hold it when the company cannot be established.

Do not add UUID values to a global non-BLE blacklist merely because one occurrence is a URL, sample, firmware-container ID, payment key or other non-Bluetooth value. The same value may be valid Bluetooth data elsewhere. Record a rejection against the exact source context, and if implementing a filter, scope it narrowly to the proven code path, with positive and negative tests for independent Bluetooth use. Keep unresolved or incomplete observations in a durable review queue.

Existing `KNOWN_SDK_UUIDS`, `KNOWN_SDK_JAVA_PACKAGES`, and `KNOWN_NON_BLE_UUIDS` heuristics are first-pass leads or legacy filters, not authority for final attribution. Do not use the historical Phase 6 generator to automatically promote inferred companies or write global exclusions. Before changing any legacy cache, establish the full effect on the affected corpus, preserve independently valid observations, and test collisions and source scope.

## Post-flight — canonical sort with `SortCLUES.py`

After Phase 6 finishes (and before the final schema validation), the agent runs the project-standard sort script that normalizes every CLUES data file in `CLUES_Schema/data/`:

```bash
python3 /Users/user/Blue2thprinting/Analysis/CLUES_Schema/scripts/SortCLUES.py
```

This script takes no arguments — it sorts all three data files in `CLUES_Schema/data/` in-place:

- `CLUES_data_human_verified.json` (the hand-curated canonical file)
- `CLUES_data_LLM_Android_APK_search.json` (this skill's output)
- `CLUES_data_LLM_web_search.json` (the sibling web-search skill's output)

What it does (per the script header):

1. Lowercases every `UUID` and `parent_UUID`.
2. Sorts entries by `(company, UUID_purpose, UUID)` — so all of a vendor's records appear together, in the same order across files.
3. Groups child characteristics under their `parent_UUID` service, with children sub-sorted by UUID.
4. Re-writes each file with `indent=4`, `ensure_ascii=False`.

Why run it from this skill at all (it lives in a sibling repo): the project's git diffs become much smaller and more reviewable when every commit lands in the same canonical order. Without the sort, every Phase-2/4/5 patch leaves entries in arbitrary apply-order, making `git diff` noisy and merge-conflict-prone. The sort is idempotent — re-running on already-sorted files is a no-op on disk content (just touches mtime).

**Concurrency caveat.** The script overwrites the same files Phase 1's worker pool writes to. Run it **only after Phase 6 completes**, never concurrently with an active Phase-1 run, or you may overwrite in-progress data with a stale sort.

**Opt-out.** Skip via `--no-sort` (or `--phase1-only`) when:
- You're going to manually edit the file before commit and don't want the script's grouping to interfere.
- The sibling files (`CLUES_data_human_verified.json` / `CLUES_data_LLM_web_search.json`) have uncommitted hand-edits the user wants preserved as-is — `SortCLUES.py` would re-sort them too.

## Validation

After running on any set of APKs, validate the output against the schema:

```bash
cd /Users/user/Blue2thprinting/Analysis/CLUES_Schema/
source venv/bin/activate
check-jsonschema --verbose --base-uri ./CLUES_schema.json \
    --schemafile ./CLUES_schema.json ./data/CLUES_data_LLM_Android_APK_search.json
```

A clean run prints `ok -- validation done`. Failures usually indicate either a malformed UUID (e.g. a 16-byte UUID that lost a hex digit during regex extraction) or a record missing one of the required fields. The script's unit-test mode (`--self-test`) exercises the regex and classifier on synthetic input — run it once after editing the extractor to catch regressions before pointing at real APKs.

## Things that intentionally do NOT happen

- **No iOS `.ipa` support.** The schema's `android_info_array` is Android-only; iOS UUID extraction is a different skill.
- **No automatic company-name guessing.** The package_id is captured verbatim into `android_info_array`; populating `company` / `UUID_name` is a human task.
- **No advertisement-data scraping.** Even though `adv_data_type_array` / `adv_data_type_str_array` are in the schema, the extractor has no way to know from static decompilation whether a UUID actually shows up on the air. Those fields are omitted.
- **No deobfuscation beyond jadx's defaults or ILSpy's managed decompilation.** Heavily obfuscated or encrypted code may hide UUIDs entirely. Managed scanning handles direct DLLs, legacy Xamarin stores, modern .NET Android `libassembly-store.so` stores in delivered XAPK splits, literal C# `Guid` fields with BLE use, inline typed GATT `Guid` calls, and narrowly evidenced 16-byte advertised service arrays. Dynamic UUID construction and other native-code formats still need manual review.
- **No value-set analysis / call-graph reconstruction.** UTDallas's [BLEScope](https://github.com/zuosi/BLE-Scope) (Soot-based VSA + backward slicing, ~2019) can recover a UUID that is assembled at runtime from string concatenation, `getString(R.string.foo)` resource lookups, or a `new UUID(longHi, longLo)` constructor. This skill cannot — it is a regex pass over decompiled source. Empirical comparison on `/Volumes/2TB_ExFAT/__BLUUID_APKS/0000` (12 APKs): this skill matched BLEScope on every package where BLEScope produced output, while also picking up the 5 packages where BLEScope crashed (e.g. on kotlinx-coroutine class shapes Soot 2.5 doesn't understand). If you ever encounter an APK that hides UUIDs behind `StringBuilder` concatenation, you'll want BLEScope; for everything else, jadx + regex + file-level scope is faster and more robust.
- **No mutation of `CLUES_data_human_verified.json`.** The skill only writes `data/CLUES_data_LLM_Android_APK_search.json`. Merging back into the canonical hand-curated file (`data/CLUES_data_human_verified.json`) is a separate review step.

## Failure modes & resume

- **jadx hangs or OOMs.** The script invokes jadx with a wall-clock timeout (default 30 minutes per APK; configurable via `--jadx-timeout-sec`). An OOM, timeout, or aborted run is reported as `jadx_failed_or_timeout` and remains retryable, even if a partial `sources/` directory exists. A completed JADX exit 3 with its finished-with-errors marker remains a usable partial result.
- **Managed-code follow-up incomplete.** `managed_incomplete` in the log and `.processed.json` means the APK contained managed assemblies but ILSpy, liblz4, assembly-store parsing, or C# decompilation failed. The command exits nonzero and a normal rerun retries that APK; fix the stated cause before treating zero UUIDs as complete. For a timeout on a large assembly or a busy host, set `APK_CLUES_ILSPY_TIMEOUT_SEC` to a longer per-assembly limit (the default is 180 seconds) for the retry. `--keep-tmp` retains the decompiled C# for manual inspection.
- **aapt missing.** The script prints `ERROR: aapt not found on PATH or under /opt/homebrew/share/android-commandlinetools/build-tools/*/aapt` and exits 2. Install with `brew install android-commandlinetools`.
- **Output file already has entries.** The extractor loads them, de-dupes by UUID, and merges `android_info_array`. Re-running the skill on the same folder is safe and idempotent.
- **Interrupted mid-folder.** The script writes the output file **after each APK**, so killing it (Ctrl-C, OOM, lid-close) loses at most the in-progress APK. The next invocation will re-process that APK because there's no per-package checkpoint other than the JSON itself — and that re-processing is cheap because the merge is idempotent.
