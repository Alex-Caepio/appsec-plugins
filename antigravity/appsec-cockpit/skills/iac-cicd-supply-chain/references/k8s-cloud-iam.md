# Kubernetes RBAC, NetworkPolicy, Seccomp & Cloud IAM Checklist

Use this checklist when auditing Kubernetes manifests, Helm charts, Kustomize overlays, Terraform, Pulumi, Bicep, or CloudFormation templates.

## 1. Kubernetes RBAC & Workload Identity

- **Excessive RBAC (`Role` / `ClusterRole` / `ClusterRoleBinding`)**:
  - Flag wildcard `"*"` in `apiGroups`, `resources`, or `verbs`.
  - Flag high-risk permissions: `secrets` (`get`/`list`/`watch` cluster-wide), `pods/exec`, `pods/attach`, `pods/portforward`, `nodes/proxy`, `escalate`, `bind`, `impersonate`, `create` on `clusterrolebindings`/`rolebindings` or `tokenrequests`.
  - Flag bindings to `system:anonymous`, `system:unauthenticated`, or broad `system:authenticated` groups.
- **ServiceAccount Token Exposure**:
  - Flag pods/Deployments omitting `automountServiceAccountToken: false` when the workload needs no Kubernetes API access.

## 2. Pod Security Standards (`Restricted` Profile), Seccomp & Capabilities

- **Container escape / host-namespace flags**:
  - Flag `privileged: true`, `allowPrivilegeEscalation: true` (or omitted; defaults to `true`!), `hostNetwork: true`, `hostPID: true`, `hostIPC: true`, `hostUsers: true`, and `hostPath` volume mounts (especially `/var/run/docker.sock`, `/proc`, `/sys`, `/etc`).
- **User, Capabilities & Seccomp**:
  - Verify `runAsNonRoot: true` and non-zero `runAsUser` (`> 0`).
  - Verify `capabilities.drop: ["ALL"]` and flag dangerous `add` entries (`SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `DAC_OVERRIDE`, `NET_RAW`).
  - Verify `seccompProfile.type: RuntimeDefault` (or `Localhost` profile) at pod/container `securityContext` and `readOnlyRootFilesystem: true` where stateful writes use bounded `emptyDir` / PVC mounts.

## 3. Kubernetes `NetworkPolicy` & Egress Isolation

- Flag namespaces running production workloads without a default-deny ingress and egress `NetworkPolicy` (`podSelector: {}`, `policyTypes: ["Ingress", "Egress"]`).
- Flag workloads allowed unbounded egress to cloud instance metadata endpoints (`169.254.169.254/32` or IPv6 `fd00:ec2::254/128`), internal control-plane CIDRs, or cross-tenant database namespaces.

## 4. Cloud IAM & Infrastructure Policies (AWS / GCP / Azure)

- **IAM Wildcards & Privilege Escalation**:
  - Flag `"Effect": "Allow"` with `"Action": "*"` or `"iam:*"` or `"Resource": "*"` on non-read-only policies.
  - Flag unconstrained `iam:PassRole`, `sts:AssumeRole` without resource/condition scope, `iam:CreatePolicyVersion`, `iam:PutUserPolicy`, `lambda:CreateFunction` + `iam:PassRole`.
  - Flag cross-account trust policies (`AssumeRolePolicyDocument`) missing `sts:ExternalId` or `aws:PrincipalOrgID` conditions, or allowing `"Principal": "*"`.
- **Instance Metadata & Network / Storage**:
  - Flag EC2/LaunchTemplate configs lacking IMDSv2 enforcement (`http_tokens = "required"`).
  - Flag `0.0.0.0/0` / `::/0` ingress on non-HTTP admin/DB ports (`22`, `3389`, `5432`, `3306`, `6379`, `27017`, `9200`).
  - Flag public S3/GCS/Blob ACLs or policies, unencrypted KMS-absent storage/RDS snapshots, and missing `Condition` restrictions on Secrets Manager / KMS key policies.
