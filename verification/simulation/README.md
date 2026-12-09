# Convergence simulation

A seeded, randomized schedule drives real Peerborne replicas through edits,
faults, restarts and membership changes, then checks that they converge
without losing acknowledged edits. It is randomized testing, not proof: a
passing seed shows that one schedule converged on one run.

## What is real and what is simulated

Each replica runs the built `@peerborne/core`, `@peerborne/automerge` and
`@peerborne/yjs` workspaces: `Peerborne`, `PeerborneDocument`, Web Crypto,
signing, BeeKEM, invitations, checkpoints, snapshots, pruning, GC, anti-entropy
and loads, in default (non-coordinated) mode. Only the transport is replaced.
[`net.mjs`](net.mjs) is an in-process stand-in for libp2p connections,
GossipSub, protocol streams and Bitswap. It can drop, delay, duplicate and
reorder frames, reset streams, partition and heal the network, deliver a frame
late to a replica after its sender restarted, and stall block exchange.

Every schedule starts with a founder `F`. An Automerge schedule invites a
collaborator `C` as an editor or a reader. A Yjs schedule can add a second
device `F2` of the founder. [`sim.mjs`](sim.mjs) then applies a generated list
of operations:

- single and concurrent edits from a few bytes to 1.3 MB;
- partitions, heals and fault settings;
- plaintext and encrypted checkpoints, graceful restarts and crashes;
- snapshots, GC and `requestSync()`;
- promotion, demotion, and removal followed by a fresh invitation;
- edits by a removed collaborator that keeps running;
- optional background edits on every writer while the schedule runs.

After the schedule the network heals and the run checks:

| Failure                                                    | Condition                                                             |
| ---------------------------------------------------------- | --------------------------------------------------------------------- |
| `diverged:*`                                               | Members do not reach the same heads and content.                      |
| `lost-edit`                                                | An edit that resolved is missing or wrong after convergence.          |
| `pending-changes`                                          | A replica still holds CRDT changes it could not apply.                |
| `liveness`                                                 | A new edit from a writer does not reach every member.                 |
| `retired`                                                  | An instance retired for a reason that is not a documented limitation. |
| `removed-writer-accepted`                                  | A member accepted an edit made after its author was removed.          |
| `removed-reader-reads`                                     | A removed collaborator received an edit made after its removal.       |
| `stuck-op:*`                                               | An operation stopped making progress.                                 |
| `edit-rejected`, `acl-failed:*`, `restart-failed`, `setup` | An operation that should succeed failed.                              |

An edit that only a crashed replica held, or that only a revoked collaborator
held, is not counted as acknowledged. Edits that race the author's demotion are
excluded, as described in
[limitations](../../site/src/content/docs/concepts/limitations.md#authorization-and-revocation),
and so are a collaborator's edits that the founder had not received when a
founder restart rolled back the collaborator's promotion.
Documented limitations are reported as `known=` and do not fail a run:

| Known                         | Limitation                                                                                 |
| ----------------------------- | ------------------------------------------------------------------------------------------ |
| `K1-frame-limit-retire`       | An edit over the 1.75 MiB frame limit is rejected or retires the instance.                 |
| `L-bootstrap-size`            | An invitation bootstrap over 1 MiB is refused.                                             |
| `K5-bootstrap-writers`        | An invitation is refused unless the writers are the founder and recipient.                 |
| `L-checkpoint-size`           | A checkpoint over 64 MiB cannot be exported.                                               |
| `L-demotion-race`             | Edits made concurrently with the author's demotion stay on its replica.                    |
| `L-large-catch-up-needs-load` | A sync reply over the frame limit is not sent, and loads are not configured.               |
| `L-load-response-size`        | Replicas missing edits failed their last load because its response exceeded 10 MiB.        |
| `L-pending-after-crash-loss`  | A change waits forever for an edit that only an instance that crashed or was removed held. |
| `L-reader-held-frames`        | A writer reopened after a crash lacks its own edits that only readers hold.                |
| `L-writer-held-frames`        | A writer reopened after a crash lacks its own edits that other members hold.               |

`L-demotion-race` also covers changes that wait on every other replica for the
edit the collaborator made in the race, once it is promoted again.
A collaborator that is an editor again can still send the raced edits the
others never received, so when a sync reply exceeded the frame limit and loads
are not configured, the run reports `L-large-catch-up-needs-load` instead.
`L-reader-held-frames` also covers an edit that its crash-restored author still
lacks when the only other member that holds it becomes a reader through a
demotion or a rolled-back promotion. A run reports both when the demoted
collaborator holds its raced edits and such an edit, or an edit that no member
held when its author crashed and that the collaborator applied only afterwards.
`L-writer-held-frames` covers an edit that no member held when its author
crashed, and one that every member holding it restored from its own
checkpoint and has not edited since, so none keeps the edit's delivered
history or frame, as
[local checkpoints](../../site/src/content/docs/concepts/storage.md#local-checkpoints)
describes.
`L-load-response-size` is reported even when a later edit repairs the
divergence, and `L-writer-held-frames` only when one does. A replica that
lacks only edits a collaborator made in the race, and that it never accepts
while the collaborator is a reader, is not behind for `L-load-response-size`,
and the run reports `L-demotion-race` as well.

## Timing

Runs use real time, real Web Crypto and real CRDT work, so a seed fixes the
schedule but not the interleaving. Waits judge progress instead of fixed
deadlines. A wait counts as progress whenever the heads of the replicas it
watches change or the event loop is at least half busy with work other than
the harness's own checks. An operation is stuck, and convergence or liveness
fails, only after a whole idle window without progress or after a much longer
cap, so a slow or loaded machine takes longer instead of failing.
`--time-scale` multiplies every window.

Load probes and load responses get 30 seconds, times the time scale, instead
of the library's 5-second `loadQuorumTimeoutMs` default. This is only because
the replicas share one event loop: while one responder spends several seconds
in a synchronous snapshot before it answers a load probe, every other
replica's timers wait too. With the default, probes on a slow runner kept
timing out, and each timeout doubled the requester's load backoff until its
next load came after the convergence window.

## Run

Build the workspaces first.

```sh
yarn build
node verification/simulation/run.mjs --seeds 1..20
node verification/simulation/run.mjs --seeds 1..40 --adapter yjs --devices 2
node verification/simulation/run.mjs --seeds 7 --verbose
```

| Option                  | Effect                                                           |
| ----------------------- | ---------------------------------------------------------------- |
| `--seeds 1..20,31`      | Seeds to generate and run in this process.                       |
| `--adapter automerge`   | `automerge` (default) or `yjs`.                                  |
| `--devices 2`           | Founder devices. Yjs picks one or two by default.                |
| `--ops 40`              | Schedule length. The default is 10 to 28 operations.             |
| `--max-size 200000`     | Cap edit sizes in characters.                                    |
| `--compaction both`     | `off`, `founder` or `both` instead of a random mode.             |
| `--snapshots founder`   | Only the founder takes explicit snapshots or compacts.           |
| `--churn`, `--no-churn` | Force background edits on or off.                                |
| `--out results.jsonl`   | Append one JSON result per schedule.                             |
| `--save directory`      | Write each failing schedule as `schedule-<seed>.json`.           |
| `--time-scale 2`        | Multiply idle windows and caps.                                  |
| `--verbose`             | Print each operation as it runs, and the report of passing runs. |

The command exits with status 1 when any schedule fails. A failure prints the
seed, each failure with a divergence report, the operation log and the last
library log lines.

## Replay and shrink

A saved schedule replays without the generator:

```sh
node verification/simulation/run.mjs --seeds 12 --save /tmp/sim
node verification/simulation/run.mjs --replay /tmp/sim/schedule-12.json
node verification/simulation/run.mjs --replay /tmp/sim/schedule-12.json --shrink --budget 60
```

`--shrink` removes ever smaller runs of operations while the replay still
fails with one of the original failure kinds, then writes `<name>.min.json`
and prints the remaining operations. Because the interleaving is not fixed,
replay a minimized schedule several times before treating it as a repro.

## Suites and CI

[`suites.json`](suites.json) defines the `pr` and `nightly` suites. A suite runs
each seed and each regression repro in its own process, several at a time:

```sh
node verification/simulation/run.mjs --suite pr
node verification/simulation/run.mjs --suite nightly --shard 2/4 --jobs 3
```

`yarn verify:simulation` builds the workspaces and runs the `pr` suite. Each
failing case leaves its log and schedule, and every run leaves `summary.json`,
under `verification/results/simulation/<suite>/` or `--artifacts`. Replay a
failing case with the command the summary prints.

The [CI workflow](../../.github/workflows/ci.yml) runs the `pr` suite on every
pull request and push to `main` and uploads failing schedules and logs. The
[sweep workflow](../../.github/workflows/simulation-sweep.yml) runs the larger
`nightly` suite on a schedule and on demand. It does not block pull requests.

The `pr` seeds were chosen because each passed every repeated run on `main`,
including runs under extra CPU load. Add a seed only after the same check. In
the `pr` Yjs group only the founder snapshots and edits are capped at 50,000
characters, which keeps it away from divergent two-device snapshots and large
catch-up. The `nightly` sweep runs full schedules, except that its long Yjs
churn group caps edits at 200,000 characters: uncapped, every schedule in it
writes more text than a 10 MiB load response holds.

## Regression repros

[`repros/`](repros) holds schedules that reproduced bugs. The `pr` and
`nightly` suites replay every repro except those listed in `skippedRepros`,
and a seed group skips the seeds in its `skip` map. Each entry gives its
reason: the fix is still in an open pull request, the failure is an open bug,
or the schedule runs into a documented limitation. When a fix merges, remove
its entry. Add a minimized schedule when a fix lands for a failure the
simulation found. A repro's config can set `editDuringAcceptance`, which makes
the founder edit right after each invitation's `beforeAcceptance` checkpoint,
`keepDelay`, the largest delivery delay in milliseconds once the run heals the
network, 10 by default, and `loadTimeoutMs`, which sets every replica's
`loadQuorumTimeoutMs`. Each 64 KiB stream chunk waits up to `keepDelay`, so a
larger value keeps a slow link while the run converges.

## Evidence boundary

The stand-in transport has no GossipSub mesh, scoring, IHAVE/IWANT, peer
exchange, relay or backpressure, and delivers in one process. Schedules use at
most three current members plus removed collaborators, the default document
mode, and the Automerge and Yjs adapters; Loro, coordinated documents, browser storage, malicious peers and
larger groups are outside this evidence. Because load deadlines are
calibrated as described under [Timing](#timing), the simulation does not show
that loads complete within the library's 5-second default. Real-network
behavior is covered by the relay-backed suites described in the
[feature audit](../../docs/feature-audit.md).
