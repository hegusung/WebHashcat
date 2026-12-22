# Persisted cracking jobs and node reconciliation

Type: enhancement
Status: ready-for-agent

## Problem Statement

A WebHashcat user cannot submit a **Cracking job** when its assigned **Node** is unavailable. The current synchronous submission path deletes the persisted **Cracking job** when node creation fails, so the user's attack configuration and intent are lost.

A running job also does not recover reliably after a node or WebHashcat restart. HashcatNode persists sessions, but interrupted sessions are not automatically reconciled or resumed, and the current restore path does not execute the original attack with Hashcat's restore position.

## Solution

Persist every **Cracking job** and its assigned **Node** before contacting the node. If the node is unavailable, retain the job as a **Queued cracking job** and retry it through the existing Celery scheduling system once per minute.

When the node becomes available, upload the source **Hashfile** and create the node session, but do not start cracking automatically. A persisted **Start request** starts the uploaded job immediately or after a queued job is uploaded.

Reconcile persisted WebHashcat jobs with node sessions once per minute. Running jobs require two consecutive availability failures before becoming **Interrupted cracking jobs**. When the node returns, resume from Hashcat's last restore checkpoint. Intentionally paused jobs remain paused. Missing node sessions are recorded as terminal failures; the user must create a new job manually.

Expose distinct lifecycle states and controls for queued, uploaded/not started, running, paused, interrupted/recovering, failed, cancelled, expired, and completed jobs.

## User Stories

1. As a WebHashcat user, I want to submit a **Cracking job** while its assigned **Node** is unavailable, so that my attack configuration is not lost.
2. As a WebHashcat user, I want a submitted job to remain assigned to the selected **Node**, so that it does not silently run on unsuitable hardware.
3. As a WebHashcat user, I want the source **Hashfile** retained until dispatch succeeds, so that a queued job can be uploaded when its node returns.
4. As a WebHashcat user, I want a queued job to show that it is waiting for its node, so that I understand why cracking has not begun.
5. As a WebHashcat user, I want queued jobs retried every minute by the existing scheduling system, so that recovery does not depend on keeping the browser open.
6. As a WebHashcat user, I want transient connection and availability failures retried indefinitely, so that temporary outages resolve without manual resubmission.
7. As a WebHashcat user, I want permanent node or attack-configuration errors surfaced as failed jobs, so that the system does not retry an impossible operation forever.
8. As a WebHashcat user, I want to upload a queued job without starting it, so that upload and execution remain separate decisions.
9. As a WebHashcat user, I want to start an uploaded job explicitly, so that a newly uploaded attack does not consume node capacity unexpectedly.
10. As a WebHashcat user, I want a start request made while a node is unavailable to persist, so that the job starts automatically after it is uploaded.
11. As a WebHashcat user, I want to run multiple jobs on a node when the node supports it, so that WebHashcat does not impose an unnecessary global concurrency limit.
12. As a WebHashcat user, I want a running job to become interrupted only after two consecutive scheduled availability failures, so that one transient timeout does not trigger recovery incorrectly.
13. As a WebHashcat user, I want an interrupted job to resume automatically when its node returns, so that cracking continues without manual intervention.
14. As a WebHashcat user, I want an interrupted job to resume from Hashcat's last restore checkpoint, so that completed work is not discarded.
15. As a WebHashcat user, I want the system to make the checkpoint limitation visible, so that I understand that work since the last checkpoint may be repeated.
16. As a WebHashcat user, I want a job I intentionally paused to remain paused after node recovery, so that recovery does not override my explicit decision.
17. As a WebHashcat user, I want WebHashcat restarts to recover queued jobs from persisted state, so that scheduler or web-process restarts do not lose work.
18. As a WebHashcat user, I want node restarts to recover interrupted running jobs, so that a stopped node does not permanently abandon an attack.
19. As a WebHashcat user, I want reconciliation to adopt an existing matching node session, so that a lost HTTP response does not create a duplicate session.
20. As a WebHashcat user, I want every job to retain one stable random session identity, so that retries and reconciliation refer to the same job.
21. As a WebHashcat user, I want a node-session identity conflict reported as a failure, so that WebHashcat never overwrites a different attack.
22. As a WebHashcat user, I want a missing node session recorded as a terminal diagnostic state, so that I know the original execution cannot be resumed.
23. As a WebHashcat user, I want to recreate a job myself after a node session is missing, so that a new attack is an explicit user decision rather than an implicit restart from zero.
24. As a WebHashcat user, I want Retry now for retryable failures, so that I can trigger an immediate dispatch after fixing an outage or configuration issue.
25. As a WebHashcat user, I want Retry now to remain unavailable for a missing node session, so that the system does not silently discard checkpoint history.
26. As a WebHashcat user, I want to cancel a queued job, so that it never uploads after I change my mind.
27. As a WebHashcat user, I want cancellation to remove an already uploaded node session, so that cancelled work does not continue consuming node resources.
28. As a WebHashcat user, I want cancellation to prevent future automatic retries, so that a cancelled job stays cancelled.
29. As a WebHashcat user, I want a queued job whose source **Hashfile** is deleted to be cancelled with an explicit reason, so that missing input cannot be dispatched.
30. As a WebHashcat administrator, I want jobs assigned to a deleted **Node** cancelled with an explicit reason, so that jobs are not orphaned or silently reassigned.
31. As a WebHashcat user, I want a queued job whose deadline passes to become expired, so that it is not started after its intended execution window.
32. As a WebHashcat user, I want a running job whose deadline passes to be stopped and marked expired, so that the deadline applies to active execution as well as dispatch.
33. As a WebHashcat user, I want separate status labels for queued, uploaded/not started, running, paused, interrupted/recovering, failed, cancelled, expired, and completed jobs, so that each state communicates the correct next action.
34. As a WebHashcat user, I want status and controls to remain available after WebHashcat restarts, so that I can manage recovery without relying on in-memory state.
35. As a WebHashcat user, I want newly recovered potfile results to continue synchronizing after node outages, so that completed hashes eventually appear in WebHashcat as before.

## Implementation Decisions

- Extend the persisted Django **Cracking job** model with explicit lifecycle state, persisted start intent, retry/error metadata, availability-failure tracking, deadline information, and a stable random session identity. Keep the existing random-name approach; do not require UUIDs.
- Preserve the existing separation between the local **Hashfile** and node execution. Job submission persists the job first; dispatch later uploads the hashfile and creates the node session.
- Introduce one coordinator/dispatcher boundary used by user actions and the periodic task. It owns state transitions, idempotent dispatch, reconciliation, cancellation, expiry, retry classification, and outgoing node-gateway calls.
- Add a Celery periodic task running every minute. It processes queued jobs, pending start requests, interrupted jobs, and reconciliation work without requiring an active browser request.
- Retry indefinitely only for connection or availability failures. Validation errors, missing synchronized attack files, and other node-reported permanent errors become failed and stop automatic retries. Retry now may be used after the user fixes a retryable or explicitly repairable failure.
- Do not silently reassign jobs, impose a WebHashcat concurrency limit, or create a fresh session when the matching node session is missing.
- Use the stable random session identity as the idempotency key. Before creating a node session after an uncertain response, inspect the node and adopt an existing matching session instead of creating a duplicate. A configuration conflict becomes a failed job.
- The node session created by dispatch remains not started. A persisted start request causes the coordinator to start it after upload or immediately when it is already uploaded.
- Reconciliation treats WebHashcat as authoritative for queued intent, start requests, cancellation, expiration, and other terminal user decisions. Once uploaded, the node is authoritative for runtime status and progress; WebHashcat adopts that status during reconciliation.
- A single failed availability check does not interrupt a running job. Two consecutive scheduled failures classify it as interrupted. An explicit node response that the session is missing is immediately terminal and requires manual job recreation.
- Preserve intentional pauses across node restarts. Only jobs that were running when the node became unavailable are automatically resumed.
- Update HashcatNode recovery so an interrupted session executes its original attack command with `--restore-position` and the same input artifacts. `--restore` alone is insufficient because it only displays the saved command. Resume is from the last checkpoint; work after that checkpoint may repeat.
- When a queued or running job reaches its deadline, mark it expired. A running job must be stopped before the expired state is persisted.
- Cancellation marks the job cancelled, removes an uploaded node session when present, and prevents all future automatic or manual dispatch for that job.
- Deleting a source **Hashfile** cancels dependent queued jobs with a source-deleted reason. Deleting a **Node** cancels jobs assigned to it with a node-deleted reason. Neither operation silently reassigns work.
- Add UI/API representations and controls for the distinct lifecycle states, including Start, Cancel, and Retry now where permitted. Missing node sessions must not expose Retry now.
- Preserve existing potfile polling and result import behavior; node outages should defer synchronization rather than lose the per-job cursor.

## Testing Decisions

- Test external behavior at the highest practical seam: the WebHashcat coordinator/dispatcher boundary with real Django persistence and a fake node gateway. This single seam should cover job creation, scheduled dispatch, reconciliation, state transitions, idempotency, user actions, and failure classification.
- Add a narrow HashcatNode session recovery test at its existing session/process boundary to verify that interrupted jobs invoke the original attack with restore-position semantics. Do not test private command-building helpers in isolation when the session boundary can assert the observable command and resulting state.
- Good tests assert persisted job state, visible API responses, and node-gateway calls. They must not assert implementation details such as private helper names, call ordering that has no user-visible consequence, or source-code text.
- Test submission while the node is unavailable: the job persists as queued, remains assigned, and the original request does not fail by deleting the job.
- Test the minute scheduler dispatching a queued job after the node returns: the hashfile is uploaded, a not-started node session is created, and no start call occurs without a start request.
- Test a persisted start request before and after upload: the job starts exactly once after upload and survives WebHashcat restart.
- Test indefinite availability retry and manual Retry now, while confirming permanent validation errors stop automatic retries.
- Test uncertain create responses and reconciliation adopting an existing matching session without duplicate creation.
- Test configuration conflicts and missing node sessions becoming terminal failures with the required user-visible reasons and no retry action.
- Test two consecutive availability failures interrupting a running job, one transient timeout leaving it running, and a returning node resuming from the checkpoint.
- Test intentional pauses remaining paused after node recovery.
- Test node and WebHashcat restarts reconstructing state from persistence.
- Test cancellation for queued, uploaded, running, and interrupted jobs, including remote removal and suppression of future retries.
- Test source hashfile deletion and node deletion cancelling affected queued jobs with explicit reasons.
- Test queued and running deadline expiry, including stopping a running node session before marking it expired.
- Test multiple jobs can be dispatched without a WebHashcat-imposed concurrency cap, while existing node-side platform constraints remain authoritative.
- Test visible lifecycle states and permitted controls through the existing Django API/UI response seam.
- The repository's current Django test modules are empty placeholders, so these tests establish the first behavioral prior art using Django `TestCase` fixtures and a deterministic fake node gateway.

## Out of Scope

- Silent reassignment or load balancing across nodes.
- A new global or per-node concurrency limit in WebHashcat.
- Exact candidate-level continuation beyond Hashcat's last restore checkpoint.
- Automatic recreation of a missing node session.
- UUID migration or replacement of the existing stable random session identity.
- Automatic start of every uploaded job.
- Changes to hashfile ingestion, hash parsing, attack modes, synchronized rule/mask/wordlist formats, or central potfile semantics beyond outage-safe continuation.
- A new external issue tracker or changes to the existing Celery/Redis deployment model.

## Further Notes

The official Hashcat restore documentation states that restore files support resuming after power failure, but the resume command must supply the original attack inputs with `--restore-position`; `--restore` by itself only displays the saved command. The node wrapper must preserve the same hashfile, dictionary/mask, rule, and relevant attack options for checkpoint recovery to be meaningful.

The local domain glossary and the repository ADR for persisted jobs and node reconciliation are the source of the canonical terms and architectural rationale for this feature.
