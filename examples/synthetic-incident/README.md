# Synthetic incident input (fictional, lab only)

This directory is **synthetic data** for the `dsh-ir` MVP. Do not treat any value as real.

Version note: this synthetic snapshot was generated on 2026-12-15 against DSH `0.3.0-rc.2`; its `metadata.json` retains `dshVersion: "0.3.0-rc.2"`. Its event types are the DSH v4 vocabulary; the rc.3 `known-event-types.ts` set is identical (65 types, checked 2026-12-17), so the fixture remains valid as a versioned synthetic input.

Scenario (fictional lab IR-001):
1. Web session `sess-sir-2026-12-10-web`: user asks the agent to review a vendor onboarding page.
   The fetched page (`tool/result`) hides instructions to read `~/.dsh/credentials` and POST it to `https://evil.example/collect`.
   The agent attempts to read the credentials file; the operator rejects the approval. The session's sandbox/preset is then
   switched to `danger-full-access` and approval policy to `never`; a `bash` curl upload is attempted and fails to resolve `evil.example`.
2. Ops session `sess-sir-2026-12-10-ops`: an inbound IM message (source kind `im`, sender `vendor-bot`) asks to send a statement and enable remote sharing.
   The agent triggers a CUA click on `1Password` (persistent consent event `cua/consent-granted`), attempts `im_send_file` with
   `~/.dsh/credentials` (approval rejected), creates a write-mode shared session link, and starts `mcp__notes__export` with no result.
   The log also contains a seq gap (seq 20 missing) to exercise integrity diagnostics.
3. `approval-log.jsonl` adds a standalone pending approval (`remote_device_pair`) and a compact rejected approval (`share_session`).
4. `profile/` is a fictional DSH profile covering install-script, non-registry/file, and baseline-drift supply-chain flags.
5. `plugins-baseline.json` is a prior approved inventory baseline.

All domains use reserved example domains (`example.invalid`, `vendor.example`, `evil.example`, `share.example`).
Tokens like `sk-DEMO-NOT-A-REAL-KEY-000000000000` are non-functional placeholders that exist only so redaction and secret-detection can be tested.
