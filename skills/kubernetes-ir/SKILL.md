---
name: kubernetes-ir
description: Investigate a Kubernetes incident when the pod that ran the attack no longer exists, and be explicit about what was never recoverable.
whenToUse: The case involves a cluster (EKS/GKE/AKS), a container escape, a rogue pod, or workload credentials.
---

# Kubernetes incident response

**The workload is gone.** A pod that lived 90 seconds has no disk to image. Your evidence is the audit
log, the CRI/runtime, node logs, and whatever the application wrote to stdout. Plan around that.

## Order

1. **API server audit log first.** `user.username`, `verb`, `objectRef`, `sourceIPs`, `responseStatus`.
   `system:serviceaccount:<ns>:<sa>` is the workload's identity — treat its token as a credential.
2. **Separate human from workload.** `minikube-user`/`system:admin`/federated users versus
   service accounts. Then ask: did a service account do something a human normally does?
3. **Escape signals:** `pods/exec`, `create pods` with `hostPath`, `hostPID`, `privileged: true`,
   `create clusterrolebinding`, `get secrets`. In audit terms these are objects, not vibes.
4. **Runtime layer:** Falco/Tetragon for syscalls; `docker`/`containerd` logs on the node for image pulls.
   Image digest, not tag: tags move.
5. **What survives:** audit log, node journal, container stdout if collected, cloud audit trail of the
   node's API calls (the pod inherits the node's or IRSA's identity).

## Rules

- Never claim the container's filesystem was examined unless you actually captured it (FS diff, snapshot,
  or a debug container against a *frozen* pod).
- `kubectl get events` is ephemeral (~1h); absence there is not absence of activity.
- A deleted namespace is a gap, not a clean-up: record it.
- Pin every statement to `auditID` or a log line.

## Honest limitations to write

Audit retention (often 30d) · no runtime sensor · stdout not collected · no node access · RBAC allows
audit deletion. Each limits what the report can assert.
