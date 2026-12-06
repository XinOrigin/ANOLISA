---
name: k8s-admin
version: 0.1.0
description: Use this skill when operating a Kubernetes cluster via kubectl - checking cluster and node health, triaging pods (CrashLoopBackOff, ImagePullBackOff, OOMKilled, Pending/Unschedulable, Evicted), inspecting warning events, auditing Deployments/StatefulSets/DaemonSets/PVCs/CoreDNS, reading bounded pod logs, and running read-only rollout preflight checks. Triggers on kubectl get/describe/logs/events/top/rollout/drain/cordon/apply/delete, pod crash or scheduling triage, node NotReady/pressure diagnostics, PVC Pending investigation, and safe rollout planning.
layer: application
lifecycle: production
category: devtools
tags: [kubernetes, k8s, kubectl, pods, deployments, rollout, troubleshooting, devops]
platforms:
  - claude-code
  - gemini-cli
  - openai-codex
license: Apache-2.0
maintainers:
  - github: XinOrigin
---

# Kubernetes Cluster Administration

Day-2 operational management for Kubernetes clusters via `kubectl`. This skill
covers the safety-critical work of an SRE / cluster operator: verifying context
and cluster reachability, diagnosing node health and resource pressure, triaging
failing pods (`CrashLoopBackOff`, `ImagePullBackOff`, `OOMKilled`, `Pending` /
`Unschedulable`, `Evicted`), auditing workload readiness and storage bindings,
checking Services/Endpoints and CoreDNS, reading bounded logs without flooding
the terminal, and running read-only rollout preflight checks before any change.

The cluster is treated as a shared production asset: read-only diagnostics
always come first, the active context and namespace are verified before every
action, state-changing operations require `--dry-run` / `kubectl diff` plus
explicit user confirmation, and `Secret` values or `kubeconfig` credentials are
never printed.

---

## When to use this skill

Trigger this skill when the user:

- Asks to check cluster health, `kubectl` context, API server reachability, or
  node conditions (`NotReady`, `MemoryPressure`, `DiskPressure`, `PIDPressure`,
  cordoned/unschedulable nodes)
- Needs to troubleshoot failing pods (`CrashLoopBackOff`, `ImagePullBackOff`,
  `ErrImagePull`, `OOMKilled` / exit 137, `Pending` / `Unschedulable`,
  `Evicted`, `CreateContainerConfigError`, stuck init containers, high restarts)
- Wants to inspect Kubernetes Warning events, bounded pod logs (`--tail`,
  `--since`, `--previous`), or workload rollout health (`Deployment`,
  `StatefulSet`, `DaemonSet`)
- Needs to investigate `PersistentVolumeClaim` (`Pending` / `Lost`),
  `PersistentVolume` (`Released` / `Failed`), Service/Endpoints mismatches, or
  CoreDNS resolution issues
- Wants a preflight safety check before a rollout, scaling change, node
  `cordon`/`drain`, or manifest update (`kubectl diff`, `--dry-run=server`,
  PodDisruptionBudget audit)

Do NOT trigger this skill for:

- Single-host Docker or Podman container management without Kubernetes - use
  `docker-admin`
- Host Linux OS administration (`systemd`, `firewalld`, `NetworkManager`, disk
  resizing, kernel sysctl tuning) - use `alinux-admin`, `storage-resize`, or
  `ktuner`
- Green-field cluster provisioning, `kubeadm` bootstrap, Terraform/IaC control
  plane creation, or cloud IAM/VPC networking - outside day-2 `kubectl`
  operations
- Application business-logic debugging inside user source code or database
  query tuning - isolate the Kubernetes boundary (pod exit code, probe failure,
  resource limits, DNS/Endpoints, PVC mount) and hand off backend internals to
  `mysql-admin`, `redis-admin`, or the relevant service skill

---

## Key principles

1. **Read-only first** - Diagnose with `kubectl get`, `kubectl describe`,
   `kubectl events`, bounded `kubectl logs`, and `scripts/k8s-inspect.sh`
   before changing any cluster state. Every mutation must answer "why".
2. **Verify context and namespace explicitly** - Never assume the current
   `kubectl` context or default namespace is safe. Always display
   `kubectl config current-context` and pass an explicit `-n <namespace>` (or
   `-A` for read-only inventory) so a staging command never hits production.
3. **Dry-run and diff before any mutation** - Before `kubectl apply`, `patch`,
   `scale`, `rollout`, `cordon`, `drain`, or `delete`, preview the exact impact
   with `kubectl diff` / `--dry-run=server` (or a read-only listing for
   `delete`/`drain`), show the blast radius and rollback command, and obtain
   explicit user confirmation.
4. **Bounded output and non-interactive only** - Agent runtimes are
   non-interactive. Never run bare `kubectl logs -f`, `kubectl get -w` /
   `--watch`, `kubectl exec -it`, `kubectl edit`, or `kubectl port-forward`
   (blocking commands hang until killed). Always bound log reads with
   `--tail` / `--since` and use `--request-timeout` on API calls.
5. **Strict secret and kubeconfig redaction** - NEVER run
   `kubectl get secret -o yaml`, `kubectl get secret -o json`, base64-decode
   Secret data, or print `kubeconfig` tokens, `client-key-data`, passwords, or
   private keys. Redact Bearer/Basic headers, Cookies, JWTs, URL credentials,
   and literal secret env values in all diagnostic output.
6. **Protect availability and PodDisruptionBudgets** - Audit node health,
   replica counts, `PodDisruptionBudget` (`disruptionsAllowed`), readiness
   probes, and resource limits before rolling out or draining nodes. Treat
   single-replica workloads and `Recreate` strategies as downtime risks.

---

## Step zero: probe the environment

Run these read-only checks before any other action (or run the bundled helper
`scripts/k8s-inspect.sh cluster --json`):

```bash
# Confirm kubectl binary and client/server version
command -v kubectl
kubectl version --output=json --request-timeout=10s

# Verify active context and target namespace (NEVER skip this)
kubectl config current-context
kubectl config view --minify --output='jsonpath={.contexts[0].context.namespace}'; echo

# Quick read-only cluster snapshot via bundled helper
scripts/k8s-inspect.sh cluster --json
scripts/k8s-inspect.sh summary --all-namespaces --json
```

If using a non-default kubeconfig or context, pass `--kubeconfig <path>` and
`--context <name>` explicitly. Confirm the kubeconfig file is a regular file
owned by the operator with restrictive permissions (`0600`), never a symlink
or world-writable file. If `kubectl` returns `Forbidden` (RBAC), report the
exact verb/resource gap (`kubectl auth can-i <verb> <resource> -n <ns>`) rather
than requesting `cluster-admin` privileges.

---

## Cluster and node health diagnostics

```bash
# Structured node health, conditions, taints, and unschedulable audit
scripts/k8s-inspect.sh nodes --json

# Read-only manual commands
kubectl get nodes -o wide --request-timeout=15s
kubectl top nodes 2>/dev/null || true
kubectl describe node <node-name> | grep -A 15 -E 'Conditions:|Taints:|Allocated resources:'
```

Key signals to flag immediately:

- **`Ready=False` or `Ready=Unknown` (`NotReady`)**: kubelet stopped posting
  heartbeats, container runtime hung, or node network partitioned. Check node
  events and do not schedule or drain blindly until blast radius is known.
- **`MemoryPressure=True`, `DiskPressure=True`, `PIDPressure=True`**: kubelet
  will begin evicting pods (`Evicted`) and rejecting new scheduling. Inspect
  node allocatable resources and host disk/memory pressure (hand off OS disk
  work to `alinux-admin` / `storage-resize`).
- **`NetworkUnavailable=True`**: CNI plugin failed to configure node routing.
- **`spec.unschedulable: true` (cordoned)**: node is marked `SchedulingDisabled`;
  verify whether maintenance is active before uncordoning.

---

## Pod and workload triage

Run structured diagnostics first:

```bash
scripts/k8s-inspect.sh pods --namespace <ns> --json
scripts/k8s-inspect.sh events --namespace <ns> --json
scripts/k8s-inspect.sh workloads --namespace <ns> --json
```

### Common pod failure patterns

| Symptom | Root-cause clues | First read-only checks |
|---------|------------------|------------------------|
| `CrashLoopBackOff` | Container starts and exits non-zero repeatedly; kubelet backs off exponentially | `scripts/k8s-inspect.sh logs --namespace <ns> --pod <pod> --previous --tail 100` + inspect `.lastState.terminated.exitCode` and `reason` |
| `OOMKilled` (exit `137`) | Container exceeded `resources.limits.memory` or host hit memory pressure | Confirm `terminated.reason == OOMKilled`, inspect container memory `requests`/`limits`, and review memory growth before proposing limit increase |
| `ImagePullBackOff` / `ErrImagePull` | Wrong image tag/digest, private registry missing `imagePullSecrets`, registry auth/network timeout | Check pod Warning events (`Failed` / `BackOff`) for exact registry error (redact any credentials) |
| `Pending` / `Unschedulable` | Insufficient CPU/memory, node affinity/taint mismatch, or unbound PVC | Check `PodScheduled=False` condition message and `FailedScheduling` events; check `scripts/k8s-inspect.sh storage` |
| `Evicted` | Node `DiskPressure` / `MemoryPressure` or ephemeral-storage limit exceeded | Check `status.message` and node pressure conditions via `nodes` subcommand |
| `CreateContainerConfigError` | Missing referenced `ConfigMap` or `Secret` key (never print Secret values) | Check `kubectl describe pod <pod> -n <ns>` Events and verify object names exist (`kubectl get cm,secret -n <ns>` lists names only) |
| Stuck `Init:0/1` or `Init:CrashLoopBackOff` | Init container failing dependency check or migration | Read bounded init container logs: `scripts/k8s-inspect.sh logs -n <ns> --pod <pod> --container <init-name> --tail 100` |
| Running but `0/1 Ready` | `readinessProbe` failing (wrong path/port, slow startup, backend dependency down) | Check `Unhealthy` Warning events and probe configuration |

### Workload reliability checks

The `workloads` subcommand audits `Deployment`, `StatefulSet`, and `DaemonSet`
objects for:

- **Unavailable replicas** (`readyReplicas < desired` or `unavailableReplicas > 0`)
- **Progress deadline exceeded** (`Progressing=False`, `ProgressDeadlineExceeded`)
- **Single-replica exposure** (`replicas == 1`, zero redundancy during rollout or
  node drain)
- **`Recreate` strategy** on Deployments (terminates all pods before creating
  replacements)
- **Mutable `:latest` or untagged images** (breaks deterministic rollback)
- **Missing `readinessProbe` / `livenessProbe`** or **missing CPU/memory
  `limits`/`requests`**
- **Plaintext secret env vars** (literal `env[].value` on sensitive variable
  names instead of `valueFrom.secretKeyRef` - reported by name only, never value)

---

## Bounded log and event triage

Never run bare `kubectl logs -f` or dump unbounded logs into context:

```bash
# Bounded log triage with error categorization and automatic secret redaction
scripts/k8s-inspect.sh logs --namespace <ns> --pod <pod> --tail 200 --json

# Previous crashed container instance (essential for CrashLoopBackOff / OOMKilled)
scripts/k8s-inspect.sh logs --namespace <ns> --pod <pod> --container <name> --previous --tail 200

# Recent Warning events sorted by timestamp
scripts/k8s-inspect.sh events --namespace <ns> --json
kubectl get events -n <ns> --field-selector type=Warning --sort-by='.lastTimestamp' --request-timeout=15s | tail -n 50
```

All log samples and event messages emitted by `k8s-inspect.sh` automatically
redact PEM private keys, `Bearer`/`Basic` Authorization tokens, `Cookie` /
`Set-Cookie` values, JWTs, URL-embedded `user:pass@host` credentials, sensitive
query parameters, and `password`/`token`/`secret`/`client-key-data` key-value
pairs.

---

## Storage (PVC/PV), Services, and CoreDNS diagnostics

```bash
# Audit PersistentVolumeClaims (Pending/Lost) and PersistentVolumes (Failed/Released)
scripts/k8s-inspect.sh storage --namespace <ns> --json
scripts/k8s-inspect.sh storage --all-namespaces --json

# Service selector -> Endpoints verification (empty Endpoints = traffic blackhole)
kubectl get svc,endpoints -n <ns> --request-timeout=15s

# CoreDNS health in kube-system (read-only)
scripts/k8s-inspect.sh pods --namespace kube-system --selector k8s-app=kube-dns --json
scripts/k8s-inspect.sh workloads --namespace kube-system --json
```

Common storage and DNS clues:

- **PVC stuck `Pending`**: check `FailedProvisioning` / `WaitForFirstConsumer`
  events, `StorageClass` existence, CSI driver pods, and zone topology.
- **PVC `Lost` or PV `Released`**: do NOT delete PV/PVC blindly (data loss
  risk); check `persistentVolumeReclaimPolicy` (`Retain` vs `Delete`).
- **Service has empty `Endpoints`**: Service `spec.selector` does not match Pod
  labels, or Pods are failing `readinessProbe` (unready pods are removed from
  active Endpoints).
- **Cluster DNS timeouts / `NXDOMAIN`**: check `kube-system` CoreDNS pod health,
  restarts, and `kube-dns` Endpoints; check pod `dnsPolicy` and `ndots` config.

---

## Safe rollout preflight and node maintenance

Walk through `references/rollout-safety-checklist.md` before every rollout,
manifest change, node drain, or deletion.

```bash
# 1. Read-only rollout preflight (audits Deployments, PDBs, node health, events)
scripts/k8s-inspect.sh rollout-preflight --namespace <ns> --deployment <name> --json

# 2. Preview exact server-side diff and dry-run before applying manifests
kubectl diff -f manifest.yaml -n <ns>
kubectl apply --dry-run=server -f manifest.yaml -n <ns>

# 3. ONLY after preflight passes AND user explicitly confirms:
kubectl apply -f manifest.yaml -n <ns>
kubectl rollout status deployment/<name> -n <ns> --timeout=120s

# 4. Rollback command (keep ready before any rollout)
kubectl rollout history deployment/<name> -n <ns>
kubectl rollout undo deployment/<name> -n <ns>
```

For node maintenance (`cordon` / `drain`), always run read-only inventory first:

```bash
# List non-DaemonSet pods currently on the target node and check PDBs
kubectl get pods --all-namespaces --field-selector spec.nodeName=<node> -o wide
kubectl get pdb --all-namespaces
# Dry-run drain preview (read-only)
kubectl drain <node> --ignore-daemonsets --dry-run=client
```

---

## Helper script usage

The bundled scripts under `scripts/` use zero third-party dependencies (Bash +
Python 3 stdlib) and default to strictly read-only `kubectl` verbs:

```bash
scripts/k8s-inspect.sh --help
scripts/k8s-inspect.sh cluster [--context NAME] [--kubeconfig PATH] [--timeout N] [--json]
scripts/k8s-inspect.sh nodes [--selector EXPR] [--context NAME] [--kubeconfig PATH] [--json]
scripts/k8s-inspect.sh pods [--namespace NS | --all-namespaces] [--selector EXPR] [--restart-threshold N] [--json]
scripts/k8s-inspect.sh events [--namespace NS | --all-namespaces] [--limit N] [--json]
scripts/k8s-inspect.sh workloads [--namespace NS | --all-namespaces] [--json]
scripts/k8s-inspect.sh storage [--namespace NS | --all-namespaces] [--json]
scripts/k8s-inspect.sh logs --pod NAME [--namespace NS] [--container NAME] [--tail N] [--since DUR] [--previous] [--json]
scripts/k8s-inspect.sh rollout-preflight [--namespace NS | --all-namespaces] [--deployment NAME] [--json]
scripts/k8s-inspect.sh summary [--namespace NS | --all-namespaces] [--json]
```

Exit codes: `0` = healthy / no findings, `1` = critical finding / rollout
blocked / `kubectl` failure / unsafe kubeconfig, `2` = invalid CLI arguments or
rejected unsafe identifier, `3` = warnings only (no critical failures).

---

## Quick troubleshooting table

| Symptom | Locate with | Action |
|---------|-------------|--------|
| `CrashLoopBackOff` | `scripts/k8s-inspect.sh pods -n <ns>` + `logs --pod <p> --previous --tail 100` | Fix app/config/dependency crash cause from previous container logs |
| `OOMKilled` (exit `137`) | `scripts/k8s-inspect.sh pods -n <ns>` + container limits | Check memory leak vs undersized `limits.memory`; propose confirmed manifest update |
| `ImagePullBackOff` | `scripts/k8s-inspect.sh events -n <ns>` + pod image | Verify image repository/tag and `imagePullSecrets` name (never dump secret data) |
| `Pending` / `Unschedulable` | `scripts/k8s-inspect.sh pods` + `nodes` + `storage` | Resolve node capacity/taint/affinity mismatch or unbound PVC |
| `Evicted` pods | `scripts/k8s-inspect.sh nodes` + `pods` | Resolve node `DiskPressure`/`MemoryPressure` first; clean evicted pods only with confirmation |
| Node `NotReady` | `scripts/k8s-inspect.sh nodes` + `events` | Check kubelet/runtime/network status; do not force-delete StatefulSet pods |
| PVC `Pending` / `Lost` | `scripts/k8s-inspect.sh storage -n <ns>` + `events` | Check StorageClass, CSI provisioner, zone constraints, and reclaim policy |
| Service unreachable / 503 | `kubectl get svc,endpoints -n <ns>` + `pods` | Fix mismatched label selector or failing `readinessProbe` |
| DNS lookup failures | `pods -n kube-system --selector k8s-app=kube-dns` | Inspect CoreDNS pod health, logs, and `kube-dns` Endpoints |
| Rollout stuck / blocked | `scripts/k8s-inspect.sh rollout-preflight -n <ns> --deployment <d>` | Check `ProgressDeadlineExceeded`, `PDB` `disruptionsAllowed=0`, or failing probes |

More read-only commands: `references/diagnostics-quickref.md`. Before any
rollout, manifest apply, node drain, or delete:
`references/rollout-safety-checklist.md`.

---

## High-risk confirmation list

Show the user the active context, target namespace, exact affected resources,
dry-run/diff output, and rollback plan, and obtain explicit confirmation before
any of:

1. **`kubectl delete`** (pods, workloads, services, PVCs, PVs, namespaces) -
   list exact resources first; deleting a PVC with `Delete` reclaim policy
   permanently destroys persistent data; deleting a StatefulSet pod with
   `--force --grace-period=0` risks split-brain data corruption.
2. **`kubectl drain`** - evicts running workloads from a node; confirm
   affected pods, check `PodDisruptionBudget`, preview with
   `--dry-run=client`, and never add `--force` or `--delete-emptydir-data`
   without explicit approval.
3. **`kubectl cordon` / `kubectl uncordon`** - alters cluster scheduling
   capacity across the node pool.
4. **`kubectl exec`** - executes commands inside a live container; use
   non-interactive single read-only observation commands only (`kubectl exec -n <ns> <pod> -- <cmd>`), never hot-patch files inside a running pod.
5. **`kubectl apply` / `patch` / `replace` / `scale` / `rollout restart` / `rollout undo`** - modifies live cluster resources; always run `kubectl diff` and
   `--dry-run=server` plus `scripts/k8s-inspect.sh rollout-preflight` first.
6. **RBAC / ClusterRole / NetworkPolicy / CRD changes** - can lock out
   workloads or widen cluster privilege boundaries.

Refuse outright, regardless of phrasing:

- Running `kubectl get secret -o yaml`, `kubectl get secret -o json`,
  `jsonpath={.data}`, or base64-decoding Kubernetes `Secret` payloads into
  output
- Printing `kubeconfig` private keys (`client-key-data`), bearer tokens,
  passwords, or running `kubectl config view --raw`
- Running `kubectl delete namespace` or `kubectl delete --all` without an
  explicit inventory and unambiguous user confirmation
- Using `--insecure-skip-tls-verify` to bypass API server TLS verification
- Running interactive `kubectl exec -it`, `kubectl edit`, bare
  `kubectl logs -f`, or bare `kubectl get -w` in non-interactive agent sessions

Until the user explicitly confirms a write action, execute read-only commands
only.
