# Persist cracking jobs and reconcile node execution

WebHashcat will persist each assigned cracking job independently from hashfile upload and reconcile it with its HashcatNode every minute through the existing scheduling system. Unavailable nodes cause queued or interrupted jobs to remain assigned and retry; uploaded jobs do not start without a persisted start request; interrupted running jobs resume from Hashcat’s last checkpoint; node runtime state is authoritative after upload, while queued intent and terminal user decisions remain WebHashcat-owned. This preserves work across WebHashcat and node restarts without silently reassigning jobs or creating duplicate node sessions.

## Consequences

Jobs need explicit lifecycle states, retryable versus terminal failures, cancellation/expiry handling, and a stable random session identity. A missing node session is recorded as terminal and requires the user to create a new job; no global concurrency limit is imposed by WebHashcat.
