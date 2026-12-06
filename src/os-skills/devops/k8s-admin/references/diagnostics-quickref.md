# Kubernetes Diagnostics Quick Reference

Read-only `kubectl` and `scripts/k8s-inspect.sh` commands, ordered:
context/cluster -> nodes -> pods -> events -> workloads -> storage ->
services/DNS -> bounded logs -> rollout preflight. Safe to run on production
clusters at any time.

## Context and cluster reachability

| Command | Purpose |
|---------|---------|
| `kubectl config current-context` | Verify active cluster context before every operation |
| `kubectl version --output=json --request-timeout=10s` | Client and API server version plus reachability check |
| `scripts/k8s-inspect.sh cluster --json` | Structured cluster version, active context, and kubeconfig hygiene audit |
| `scripts/k8s-inspect.sh summary --all-namespaces --json` | End-to-end read-only health snapshot across nodes, pods, workloads, storage, and events |
| `kubectl auth can-i --list -n <ns>` | Inspect effective RBAC permissions in a namespace (never prints secrets) |

## Node health and capacity

| Command | Purpose |
|---------|---------|
| `scripts/k8s-inspect.sh nodes --json` | Audit `NotReady`, `MemoryPressure`, `DiskPressure`, `PIDPressure`, `NetworkUnavailable`, and cordoned nodes |
| `kubectl get nodes -o wide --request-timeout=15s` | Node status, Kubernetes version, OS/kernel, container runtime, and IPs |
| `kubectl top nodes` | Live node CPU/memory utilization (requires metrics-server) |
| `kubectl describe node <node> \| grep -A 15 -E 'Conditions:\|Taints:\|Allocated resources:'` | Bounded view of node conditions, taints, and resource requests/limits |

## Pod triage

| Command | Purpose |
|---------|---------|
| `scripts/k8s-inspect.sh pods --namespace <ns> --json` | Detect `CrashLoopBackOff`, `ImagePullBackOff`, `OOMKilled`, `Evicted`, `Pending`/`Unschedulable`, high restarts, missing probes/limits, plaintext secret envs |
| `scripts/k8s-inspect.sh pods --all-namespaces --json` | Cluster-wide pod anomaly scan |
| `kubectl get pods -n <ns> -o wide --request-timeout=15s` | Pod phase, ready count, restarts, age, IP, and scheduled node |
| `kubectl get pods -A --field-selector=status.phase!=Running,status.phase!=Succeeded` | Quickly list non-healthy pods across all namespaces |
| `kubectl top pods -n <ns> --sort-by=memory \| head -n 30` | Top memory-consuming pods in a namespace |
| `kubectl describe pod <pod> -n <ns> \| tail -n 60` | Recent conditions, container termination reasons, and pod events |

## Warning events

| Command | Purpose |
|---------|---------|
| `scripts/k8s-inspect.sh events --namespace <ns> --json` | Categorized and redacted Warning events |
| `kubectl get events -n <ns> --field-selector type=Warning --sort-by='.lastTimestamp' \| tail -n 50` | Latest 50 Warning events in a namespace |
| `kubectl get events -A --field-selector type=Warning --sort-by='.lastTimestamp' \| tail -n 50` | Latest 50 Warning events cluster-wide |

## Workloads and PodDisruptionBudgets

| Command | Purpose |
|---------|---------|
| `scripts/k8s-inspect.sh workloads --namespace <ns> --json` | Audit Deployments, StatefulSets, and DaemonSets for unavailable replicas, progress deadline, single-replica risk, probes, and limits |
| `kubectl get deploy,sts,ds -n <ns> -o wide` | Desired vs ready vs available replica overview |
| `kubectl rollout status deployment/<name> -n <ns> --timeout=30s` | Check active rollout progress |
| `kubectl rollout history deployment/<name> -n <ns>` | Inspect recorded rollout revisions for rollback planning |
| `kubectl get pdb -A` | Check `MIN AVAILABLE`, `MAX UNAVAILABLE`, and `ALLOWED DISRUPTIONS` |

## Storage (PVC and PV)

| Command | Purpose |
|---------|---------|
| `scripts/k8s-inspect.sh storage --namespace <ns> --json` | Flag `Pending`/`Lost` PVCs and `Failed`/`Released` PVs |
| `kubectl get pvc -n <ns> -o wide` | Claim status, bound volume, capacity, access modes, and StorageClass |
| `kubectl get pv` | Cluster PersistentVolume phases and reclaim policies (`Retain` vs `Delete`) |
| `kubectl get sc` | Available StorageClasses and default provisioner |

## Services, Endpoints, and CoreDNS

| Command | Purpose |
|---------|---------|
| `kubectl get svc,endpoints -n <ns>` | Confirm Services have populated ready Endpoint addresses |
| `kubectl get ingress -n <ns>` | Inspect Ingress hosts, classes, and backend routing |
| `scripts/k8s-inspect.sh pods --namespace kube-system --selector k8s-app=kube-dns --json` | Check CoreDNS pod readiness and restart counts |
| `kubectl get endpoints kube-dns -n kube-system` | Confirm cluster DNS Service has live backend pods |

## Bounded pod logs (redacted, non-interactive)

| Command | Purpose |
|---------|---------|
| `scripts/k8s-inspect.sh logs --namespace <ns> --pod <pod> --tail 200 --json` | Categorized, secret-redacted log triage (bounded to 200 lines) |
| `scripts/k8s-inspect.sh logs --namespace <ns> --pod <pod> --container <c> --previous --tail 200` | Redacted logs from the previous crashed container instance |
| `kubectl logs -n <ns> <pod> -c <container> --tail=100 --since=30m --request-timeout=15s` | Bounded recent logs (never use bare `-f`) |

## Rollout preflight and dry-run previews

| Command | Purpose |
|---------|---------|
| `scripts/k8s-inspect.sh rollout-preflight --namespace <ns> --deployment <name> --json` | Read-only preflight across Deployment status, PDBs, nodes, and recent Warning events |
| `kubectl diff -f manifest.yaml -n <ns>` | Server-side diff before applying changes |
| `kubectl apply --dry-run=server -f manifest.yaml -n <ns>` | Admission and schema validation without mutating cluster state |
| `kubectl drain <node> --ignore-daemonsets --dry-run=client` | Preview pods affected by a node drain without evicting anything |
