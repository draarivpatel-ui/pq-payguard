# PQ PayGuard demo guide

This file is the judge-facing walkthrough of the live demo and the exact
runbook for the Aevum testnet deployment. Nothing here is simulated prose:
every UI step describes a control that exists on the page today, and every
command is the one the repo actually ships.

Live demo: <https://aariv.xyz/pq-payguard/>
Public repo: <https://github.com/draarivpatel-ui/pq-payguard>

## Deployment status

**Ready for 1-command deploy with the funded testnet wallet.** The contract is
written, compiled and covered by 112 passing Foundry tests, and the deploy +
verify path is scripted end to end. As of the last update of this file, no
testnet deployment has been performed yet, so no transaction hashes are
claimed below. The `Deployment record` table is a template that is filled in
from the real `deployments/qday-testnet.json` the deploy script writes.

## Exact architecture

```
 browser / node (zero runtime dependencies, works offline)
 +------------------------------------------------------------------+
 |  risk.js     exposure score 0..100 with itemized factors          |
 |  commit.js   SHA-256 attestation + keccak commitment preimage     |
 |  chain.js    Aevum chain 44005 constants + calldata builders      |
 |  abi.js      hand rolled ABI codec (keccak.js selectors)          |
 |  sim.js      PayGuardSim: policy-path mirror, simplified ledger |
 |  rpc.js      opt-in JSON-RPC reads + deterministic fallback       |
 |  wallet.js   EIP-1193 connect + switch to 0xabe5                  |
 |  pqsig.js / attacks.js / compare.js / receipt.js / selftest.js    |
 +-----------------------------+------------------------------------+
                               | calldata / signed tx
                               v
 +------------------------------------------------------------------+
 |  PQPayGuardEscrow.sol  (Solidity 0.8.30, cancun, via_ir)          |
 |                                                                  |
 |  Session {operator, guardian, maxPerTx, capTotal, expiry,         |
 |           mediumDelay, highDelay, spent, paused, revoked}         |
 |  Escrow  {sessionId, payer, recipient, amount, score, tier,       |
 |           attestationHash, commitmentHash, deadline, status,      |
 |           guardianApproved}                                       |
 |                                                                  |
 |  createSession / setSessionPaused / revokeSession                 |
 |  createEscrow    recompute commitment, pull tUSD8                 |
 |  release         tier gate: instant | timelock | +guardian | never|
 |  guardianApprove / revokeEscrow                                   |
 +------------------------------------------------------------------+
                               |
                               v
             tUSD8 (ERC-20, 6 decimals)
    0x456569838f1d43009A91ebA4263147Afd7233483
```

One end to end flow, as the challenge requires:

1. The payer opens a session: an operator agent key, a guardian, a
   per-escrow cap, a cumulative cap, an expiry, and the Medium/High delays.
2. Off chain, `risk.js` scores the receiving scheme 0..100 and `commit.js`
   builds the domain separated `attestationHash` plus the keccak
   `commitmentHash` over chain id, contract, session, payer, recipient,
   amount, score, attestation and deadline.
3. `createEscrow` recomputes the commitment on chain. A mismatched field
   (including a lowered score) reverts before any token moves.
4. The tier picks the release path: Low 0-29 instant, Medium 30-59 session
   timelock, High 60-84 extended timelock plus guardian co-sign, Critical
   85-100 quarantined with `release()` always reverting.
5. The payer's `revokeEscrow` is the escape hatch that refunds any funded
   escrow in any tier, and `revokeSession` freezes every escrow under it.

## Threat model

This is a self-attested, payer-controlled testnet demonstration. The contract authenticates the payer or delegated operator; it does not authenticate the score, the evidence, an issuer identity, or a receipt root. The receipt wallet is a one-time in-memory signature demo, not on-chain payment evidence or a payment replay shield.

| # | Threat | Contract / system mitigation |
| --- | --- | --- |
| 1 | A score or attestation is swapped after the commitment is chosen | `createEscrow` recomputes the keccak commitment over all nine bound fields and reverts on mismatch. This proves same-commitment consistency, not the truth of the self-attested score |
| 2 | Compromised operator or agent key goes on a spending run | Session enforces per-transaction cap, cumulative cap and expiry; payer revokes the session instantly |
| 3 | Tampered transfer calldata or swapped recipient | Commitment binds payer, recipient, amount and deadline; the UI never relays unsigned calldata |
| 4 | Replay of a consumed release or old escrow id | Terminal escrow state makes the second release or revoke revert. Funding calls do not consume a payment nonce; repeated authorized funding can open another same-recipient escrow within the caps |
| 5 | Merchant tries to look safer by downgrading its scheme | A different score or evidence hash produces a different commitment. Because the demo is self-attested, this detects substitution after commitment but does not independently authorize the original evidence |
| 6 | Guardian overreach or refusal griefs a Low/Medium payment | Guardian co-sign is only mandatory on the High tier; the payer can always `revokeEscrow` and reclaim |
| 7 | Reentrancy through the token callback | Checks-effects-interactions, a reentrancy lock, exact deltas for intended ERC-20 funding; proven with a hostile `ReentrantToken` mock |
| 8 | `release()` frontrunning or permissioned release | Release is permissionless by design: the outcome depends only on the stored tier, timelock and guardian flag |

## Live web demo walkthrough

The page at `https://aariv.xyz/pq-payguard/` runs entirely client side. It
reaches the network only when you press `Probe testnet` or `Read on chain`, or
use the wallet buttons. The walkthrough below touches every judging surface in order.

1. **Hero and the gate.** The landing panel shows the four-tier table. Point
   at the Critical row: quarantined, `release()` always reverts. This table
   is the contract, not marketing copy: the same boundaries live in
   `tierOf` in Solidity and in `sim.js`.
2. **Score a payment** (`#score`). Leave the defaults, including the already
   checked `public key already revealed on chain` box, then change
   `Receiving signature scheme` to `rsa-2048`. The ring lands on `100`
   (clamped) at `critical`. Untick the reveal box and switch to `ml-dsa-65`:
   the same payment drops to `low`.
   Under it, `attestationHash`, `commitmentHash` and the exact
   `createEscrow` calldata recompute live. Change any escrow field and the
   commitment changes, which is the binding property the contract enforces.
3. **Run the state machine** (`#sim`). Press `Create session`, then `Fund
   escrow`. With a low score the escrow releases instantly. Fund a second
   escrow with `Risk score override` set to `70`, select the funded escrow,
   act as the guardian to `guardianApprove`, then `Warp` past the high delay
   and click `Release`. For a low-score escrow, select the funded escrow and
   click `Release`; no guardian approval is needed. Fund a third at score
   `95`: `release` reverts, and the payer `revoke` returns the tokens. Every
   step lands in the audit trail, exportable as JSON.
4. **Break it** (`#attacks`). `Run five defense checks plus the toy illustration`: signature replay,
   cross-chain domain forgery, one-time leaf reuse, Merkle proof tampering,
   a toy discrete-log drain against a deliberately tiny classical key, and a
   limit/guardian bypass. Every verdict is computed live against `PayGuardSim`,
   a policy-path mirror with a simplified token ledger.
5. **Cost and budget** (`#compare`). The comparator prices signature bytes
   and modeled gas across Merkle heights; the planner shows how fast a
   stateful hash wallet burns leaves and when rotation is mandatory.
6. **Receipts and self tests** (`#verify`). `Build + WOTS sign` a receipt,
   then verify it. A signed pass means `demo signature matches supplied root`;
   an unsigned pass means `digest matches`. Neither label claims issuer
   identity or on-chain payment proof. `Verify tampered copy` watches
   detection. `Run self tests` executes the in-page battery (SHA-256 and keccak known
   answers, WOTS round trips, Merkle proofs, five defense checks plus the toy illustration, receipts,
   bookmarks, simulator).
7. **Testnet panel** (`#network`). `Probe testnet` reads the live chain id
   `44005` (`0xabe5`) and block number over `https://rpc-test.qday.info`.
   `Connect wallet` + `Switch to Aevum` exercise the EIP-1193 path.
   `Read on chain` queries a deployed escrow once an address exists.

## Two-minute demo video shot list

For the submission-form demo video. Record at 1920x1080, testnet wallet
funded beforehand, hashes kept in a text file for instant pasting.

| Time | Shot | Narration beat |
| --- | --- | --- |
| 0:00 - 0:15 | Hero gate table, zoom on Critical row | Risk scores are usually metadata. This one changes what the contract does. |
| 0:15 - 0:40 | `#score`: rsa-2048 + revealed goes critical, ml-dsa-65 goes low; show hashes recompute | Same payment, different release path, bound before funds move. |
| 0:40 - 1:10 | `#sim`: create session, fund low escrow, instant release; fund critical, release reverts, payer reclaims | The gate is enforced on chain, shown here through matching policy paths. |
| 1:10 - 1:30 | `#attacks`: run the attack checks, pan the verdicts | Replay, forgery, leaf reuse, tampering and bypass fail closed; the toy drain is labeled separately. |
| 1:30 - 1:45 | `#verify`: run self tests, show the green table | In-page checks; 466 repo tests total (354 JS + 112 Foundry), run fresh before submission. |
| 1:45 - 2:00 | `#network`: probe testnet, show chain id + explorer link | Live RPC on QDay Aevum chain 44005, test tokens only. |

Backup plan if live RPC is slow during the live finalist call: this
recorded video plus the simulator, which is a policy-path offline mirror with a simplified token ledger.

## Testnet deploy runbook (1 command after funding)

Prerequisites: Foundry (`forge`, `cast`), Node 18+ overall, a dedicated
**testnet-only** key (never a real-funds key), and `tQDAY` gas from the
official faucet. The `node --env-file=.env` deploy command requires Node 20.6+;
use the labeled shell export fallback below on Node 18+ only when every
`QDAY_*` setting is in `.env`. Keep all `QDAY_*` settings in one place, either
all exported in the shell or all in `.env`, because preflight fails split or
conflicting settings. `.env` accepts only the three supported deployment keys
`QDAY_PRIVATE_KEY`, `QDAY_TUSD8` and `QDAY_RPC_URL`; every other assignment is
rejected. `.env` must use strict `KEY=VALUE` lines with no spaces around `=`.
Keep unquoted values to letters, digits, `_`, `.`, `/`, `:`, `@`, `+` and `-`;
otherwise use full single quotes. Double quotes are valid only without `$`,
backticks, backslashes or `!`. Put comments on their own lines. Only spaces,
tabs and LF line endings are accepted as whitespace. NUL bytes, carriage
returns, non-breaking spaces and other non-shell whitespace are rejected
everywhere, including inside quoted values and comments.

Choose exactly one configuration path before creating or editing `.env`. Run
preflight inside that configuration, then use the exact deploy command preflight
prints. Do not mix shell settings with file settings.

Shell-only path:

```bash
# 1. fund the deployer address at https://faucet.qday.info/en

# 2. configure this shell only; do not create .env for this path
export QDAY_PRIVATE_KEY=<testnet-only-key>
# optional: export QDAY_RPC_URL=<rpc-url>
# optional: export QDAY_TUSD8=<token-address>

# 3. preflight: env, key, toolchain, advancing live chain, official tUSD8
#    identity, creation-gas estimate and deployer fee coverage
node scripts/qday-preflight.mjs

# 4. when preflight passes, run the exact deploy command it prints.
#    For this shell-only path it prints:
#    node scripts/deploy-qday.mjs
```

File-only path:

```bash
# 1. fund the deployer address at https://faucet.qday.info/en

# 2. configure the key (file is gitignored, placeholders only)
[ -f .env ] || cp .env.example .env   # non-clobbering; then paste the testnet-only key in .env

# 3. preflight with no conflicting QDAY_* exports in this shell
node scripts/qday-preflight.mjs

# 4. when preflight passes, run the exact deploy command it prints.
#    On Node 20.6+ it prints:
#    node --env-file=.env scripts/deploy-qday.mjs
#    On Node 18+ it prints this shell export fallback for this file-only path:
#    (set -e; set -a; source ./.env; set +a; node scripts/deploy-qday.mjs)
```

```bash
# 5. verify contract source on the Blockscout explorer
#    Run the exact forge verify-contract command printed by preflight,
#    replacing <DEPLOYED_ADDRESS> with the deployed contract address. The
#    printed command embeds the resolved token address from the chosen path.
#    Manual cast substitution applies only with the default tUSD8 token, or after
#    exporting QDAY_TUSD8 in this shell:
#    cast abi-encode "constructor(address)" "${QDAY_TUSD8:-0x456569838f1d43009A91ebA4263147Afd7233483}"
```

`deploy-qday.mjs` checks the chain id, the deployer gas balance and the
`token()` view after deployment, then writes `deployments/qday-testnet.json`
with the address, deploy tx and explorer links.

## Deployment record

Filled in only from the real `deployments/qday-testnet.json` after the
deploy runs. PENDING means not done yet, never guessed.

| Item | Value |
| --- | --- |
| Contract address | PENDING testnet deploy |
| Deploy tx hash | PENDING testnet deploy |
| Explorer (address) | PENDING testnet deploy |
| Explorer (tx) | PENDING testnet deploy |
| Source verified | PENDING `forge verify-contract` run |
| Session create tx | PENDING |
| Low-tier escrow + release tx | PENDING |
| Critical-tier escrow + revert + revoke tx | PENDING |

## Runnable payment walkthrough

`node scripts/payment-walkthrough.mjs --local-anvil --json` is the verified
end-to-end payment evidence harness. It deploys `MockTUSD8` and the escrow to
local Anvil on chain id 44005, checks payer token balance and allowance before
funding, reads session and escrow ids from emitted event topics, then records
receipts and balance deltas for session creation, approval, Low-tier funding
and release, Critical-tier funding, the quarantined release path and payer
refund. The Critical read-only `eth_call` simulation is explicitly labeled with
`txHash: null`; the separate mined revert carries its own transaction hash and
`status: 0x0`. This is local Anvil evidence with the mock token, not an Aevum
deployment or the official testnet token.

For a real Aevum run after deployment, use `--live` with a dedicated
testnet-only key, `QDAY_ESCROW`, a dedicated `QDAY_RECIPIENT`, and the official
`tUSD8` token address. `QDAY_TUSD8` override mode is for non-contest testing.
No live Aevum broadcast has been performed in this repository state, so the live
transaction table below remains pending.

## Expected on-chain trail after deploy

| Step | Method | Event to show on the explorer |
| --- | --- | --- |
| Open policy | `createSession` | `SessionUpdated` |
| Fund low-risk escrow | `createEscrow` | `EscrowCreated` with tier `low` |
| Pay out | `release` | `EscrowReleased` |
| Fund critical escrow | `createEscrow` | `EscrowCreated` with tier `critical` |
| Quarantine proof | `release` reverts | mined revert visible in tx status; any read-only simulation is labeled without a tx hash |
| Payer reclaim | `revokeEscrow` | `EscrowRevoked` + refund |

## Honest scope

- Testnet only. `tUSD8` and `tQDAY` have no monetary value; no tokens are
  issued or promised.
- The exposure score is a transparent, documented heuristic. It is not a
  certified cryptanalysis or a security guarantee.
- The contract does not perform post-quantum signatures. QDay is EVM
  compatible today with a post-quantum migration path; the PQ analysis
  lives off chain and the contract enforces its consequence.
- The toy elliptic curve in the discrete-log demo is only a DLP illustration.
  The payment commitment binds the supplied fields; it does not hide
  transaction fields after publication and does not protect a compromised
  signing key.
- Signed receipt output means only that the digest or demo signature matches
  the supplied in-memory root. It is not issuer identity, not independently
  trusted evidence and not proof of an on-chain payment.


## Batch rescue beat

In the simulator, fund several escrows as the payer, then use **Batch rescue funded**. The audit trail shows one `EscrowRevoked` event per escrow plus one aggregate `EscrowsBatchRevoked`, mirroring the contract emergency path.
