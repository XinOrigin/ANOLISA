# Kubernetes Rollout and Change Safety Checklist

Walk through this checklist before every `kubectl apply`, `patch`, `scale`,
`rollout`, `cordon`, `drain`, or `delete`. If any blocking check fails, stop
and return to read-only diagnostics.

## 1. Context, scope, and permissions

- [ ] Active context verified (`kubectl config current-context`) and confirmed
      to match the intended environment (never assume dev vs staging vs prod)
- [ ] Target namespace passed explicitly (`-n <namespace>`) on every command
- [ ] Kubeconfig file is a regular file with restrictive permissions (`0600`),
      not a symlink or world-writable file
- [ ] No `--insecure-skip-tls-verify` flag is used
- [ ] No `Secret` payloads or `kubeconfig` credentials (`client-key-data`,
      tokens, passwords) are read or printed in any diagnostic step

## 2. Read-only rollout preflight

- [ ] `scripts/k8s-inspect.sh rollout-preflight --namespace <ns> --deployment <name> --json`
      reports `safe_to_rollout: true` with zero critical findings
- [ ] Target workload is not already degraded (`readyReplicas == desiredReplicas`)
      or stuck in `ProgressDeadlineExceeded`
- [ ] Cluster nodes are `Ready` without active `MemoryPressure`,
      `DiskPressure`, or `PIDPressure` conditions
- [ ] `PodDisruptionBudget` (`kubectl get pdb -n <ns>`) checked:
      `disruptionsAllowed > 0` for protected workloads
- [ ] Single-replica workloads (`replicas == 1`) or `Recreate` deployment
      strategies explicitly flagged to the user as potential brief downtime
- [ ] Container images use immutable tags or digests (avoid mutable `:latest`),
      and define `readinessProbe`, `livenessProbe`, and CPU/memory `limits`

## 3. Dry-run preview and rollback plan

- [ ] `kubectl diff -f <manifest> -n <ns>` reviewed with the user line by line
- [ ] `kubectl apply --dry-run=server -f <manifest> -n <ns>` passed admission
      and schema validation cleanly
- [ ] Current revision recorded (`kubectl rollout history deployment/<name> -n <ns>`)
      and exact rollback command prepared:
      `kubectl rollout undo deployment/<name> -n <ns>`
- [ ] Explicit user confirmation obtained after presenting context, namespace,
      affected resources, diff/dry-run output, and rollback path

## 4. Node maintenance (`cordon` / `drain`)

- [ ] Listed all non-DaemonSet pods scheduled on the node:
      `kubectl get pods -A --field-selector spec.nodeName=<node> -o wide`
- [ ] Verified remaining nodes have sufficient allocatable CPU/memory to absorb
      evicted pods without causing `Pending` / `Unschedulable` cascades
- [ ] Checked `PodDisruptionBudget` across affected namespaces so drain will
      not deadlock or violate availability guarantees
- [ ] Previewed with `kubectl drain <node> --ignore-daemonsets --dry-run=client`
- [ ] Obtained explicit user confirmation before `cordon`, `drain`, or adding
      high-risk flags such as `--delete-emptydir-data` or `--force`

## 5. Destructive actions (`delete`)

- [ ] Listed exact resource names, namespaces, and owners before proposing any
      `kubectl delete`
- [ ] For PVCs: verified bound PV `persistentVolumeReclaimPolicy` (`Delete`
      means permanent data loss; `Retain` leaves volume behind)
- [ ] For StatefulSet pods: NEVER use `--force --grace-period=0` unless node
      termination is independently confirmed (split-brain data corruption risk)
- [ ] Explicit user confirmation obtained for the exact resource list

## 6. Post-change verification

- [ ] Rollout convergence verified with bounded timeout:
      `kubectl rollout status deployment/<name> -n <ns> --timeout=120s`
- [ ] New pods confirmed `Running` and `Ready` via
      `scripts/k8s-inspect.sh pods --namespace <ns> --json`
- [ ] No new Warning events (`FailedScheduling`, `BackOff`, `OOMKilling`,
      `Unhealthy`) via `scripts/k8s-inspect.sh events --namespace <ns> --json`
- [ ] Bounded post-rollout pod logs checked via
      `scripts/k8s-inspect.sh logs --namespace <ns> --pod <new-pod> --tail 100`
- [ ] If degraded or failing readiness, trigger the prepared rollback
      (`kubectl rollout undo`) with user confirmation and preserve previous
      container logs (`--previous`) for postmortem
