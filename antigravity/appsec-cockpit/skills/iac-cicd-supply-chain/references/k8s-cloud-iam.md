# Kubernetes RBAC, NetworkPolicy, Seccomp & Cloud IAM Checklist

Use this checklist when auditing Kubernetes manifests, Helm charts, Kustomize overlays, Terraform, Pulumi, Bicep, or CloudFormation templates.

## 1. Kubernetes RBAC & Workload Identity

- **Excessive RBAC (`Role` / `ClusterRole` / `ClusterRoleBinding`)**:
  - Flag wildcard `"*"` in `apiGroups`, `resources`, or `verbs`.
  - Flag high-risk permissions: `secrets` (`get`/`list`/`watch` cluster-wide), `pods/exec`, `pods/attach`, `pods/portforward`, `pods/ephemeralcontainers`, `nodes/proxy`, `escalate`, `bind`, `impersonate`, `create` on `clusterrolebindings`/`rolebindings` or `serviceaccounts/token` (TokenRequest API), or write access to `mutatingwebhookconfigurations`/`validatingwebhookconfigurations`.
  - Flag bindings to `system:anonymous`, `system:unauthenticated`, or broad `system:authenticated` groups.
- **ServiceAccount Token Exposure**:
  - Flag pods/Deployments omitting `automountServiceAccountToken: false` when the workload needs no Kubernetes API access.

## 2. Pod Security Standards (`Restricted` Profile), Seccomp & Capabilities

- **Container escape / host-namespace flags**:
  - Flag `privileged: true`, `allowPrivilegeEscalation: true` (or omitted; defaults to `true`!), `hostNetwork: true`, `hostPID: true`, `hostIPC: true`, and `hostPath` volume mounts (especially `/var/run/docker.sock`, `/proc`, `/sys`, `/etc`). *(Note: `hostUsers: true` or omitted is Kubernetes's default and is allowed by PSS `Baseline`/`Restricted`; setting `hostUsers: false` is an optional user-namespace defense-in-depth hardening.)*
- **User, Capabilities & Seccomp**:
  - Verify `runAsNonRoot: true` and non-zero `runAsUser` (`> 0`).
  - Verify `capabilities.drop: ["ALL"]` and note that **PSS `Restricted` forbids all `capabilities.add` entries except `NET_BIND_SERVICE`** (flag `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `DAC_OVERRIDE`, `NET_RAW`, or any non-`NET_BIND_SERVICE` add).
  - Verify `seccompProfile.type: RuntimeDefault` (or `Localhost` profile) at pod/container `securityContext` and `readOnlyRootFilesystem: true` where stateful writes use bounded `emptyDir` / PVC mounts.

## 3. Kubernetes `NetworkPolicy` & Egress Isolation

- Flag namespaces running production workloads without a default-deny ingress and egress `NetworkPolicy` (`podSelector: {}`, `policyTypes: ["Ingress", "Egress"]`).
- Flag workloads allowed unbounded egress to cloud instance metadata endpoints (`169.254.169.254/32` or IPv6 `fd00:ec2::254/128`), internal control-plane CIDRs, or cross-tenant database namespaces.

## 4. Cloud IAM & Infrastructure Policies (AWS / GCP / Azure)

- **IAM Wildcards & Privilege Escalation**:
  - **AWS**: Flag `"Effect": "Allow"` with `"Action": "*"` / `"iam:*"` / `"Resource": "*"`, unconstrained `iam:PassRole`, `sts:AssumeRole` without resource/condition scope, `iam:CreatePolicyVersion`, `iam:PutUserPolicy`, `lambda:CreateFunction` + `iam:PassRole`, and cross-account `AssumeRolePolicyDocument` lacking `sts:ExternalId` / `aws:PrincipalOrgID` or allowing `"Principal": "*"`.
  - **GCP / Azure**: Flag overly broad primitive/built-in roles (`roles/owner`, `roles/editor`, `iam.serviceAccountTokenCreator`, `iam.serviceAccountUser` without resource conditions; Azure `Owner`, `Contributor`, `User Access Administrator` at subscription/management-group scope) and `allUsers`/`allAuthenticatedUsers` IAM bindings.
- **Instance Metadata & Network / Storage**:
  - Flag EC2/LaunchTemplate configs lacking IMDSv2 enforcement (`http_tokens = "required"`), GCP instances permitting legacy `v0.1`/`v1beta1` metadata without `Metadata-Flavor: Google`, or unauthenticated Azure IMDS exposure via SSRF.
  - Flag `0.0.0.0/0` / `::/0` ingress on non-HTTP admin/DB ports (`22`, `3389`, `5432`, `3306`, `6379`, `27017`, `9200`).
  - Flag public S3/GCS/Blob ACLs or policies, unencrypted KMS-absent storage/RDS snapshots, and missing `Condition` restrictions on Secrets Manager / KMS key policies.
