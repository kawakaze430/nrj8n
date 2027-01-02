# Sovereign offline deployment package

This is an offline staging and verification workflow, not evidence of a live cluster boot. The verifier performs no network access, image download, Docker/Helm install, or cluster mutation.

## Prepare trusted inputs in a controlled staging environment

1. Supply the n8n and PostgreSQL **single-platform OCI image manifests and complete blobs**, pinned by SHA-256 in a common OCI image layout under `oci/` (one index, two image manifest descriptors). Prepare these artifacts using your approved image exporter; external image registries must not be contacted from the sovereign deployment environment.
2. Copy the checked-in `deploy/sovereign/compose.yaml` to `deploy/compose.yaml` and the `helm/` directory to `deploy/helm/` inside the bundle directory. Do not package live credentials. Configure the signed local registry and the two exact image digests.
3. Render with the trusted chart/Compose tooling for the target namespace and release. Record the normalized `docker compose config --format json` as `rendered/compose.json`; convert `helm template <release> ... --namespace <namespace>` YAML documents into a JSON array `rendered/kubernetes.json`. Use placeholder credentials in the recorded render, never the actual deployment Secret. Supply an actual SPDX 2.x inventory under `sbom/spdx.json` with image SHA-256 checksums and license notices in `LICENSES.txt`. Do not use placeholder SBOM or digest values for a real package.
4. Provide a release identity JSON containing `version: 1`, authenticated `tenantId` and `workspaceId`, DNS-label `releaseName` and `namespace`, `chartVersion`, exact 40-character `gitRevision`, approved local `registry` and two ordered `images` entries (roles `n8n`, `postgres`, each with `reference`, `digest` in sha256:<hex> form, and `platform` linux/amd64 or linux/arm64). Do not include the signing private key in the package.
5. From a checked-out verifier running Node 24, stage and sign:
   
       node --experimental-transform-types scripts/nrj8n-sovereign-bundle.mjs stage /path/bundle /path/release.json /path/trusted-private.pem

6. Transfer the full bundle through your authorized offline channel. Verify against the independently trusted public key before importing any images:

       node --experimental-transform-types scripts/nrj8n-sovereign-bundle.mjs verify /path/bundle /path/trusted-public.pem

The verifier compares the exact file inventory and stream hashes, checks OCI closure/platform, checks image pins, rootless and no external exposure in rendered configs, and requires SPDX image checksums. Extra files, symlinks, missing blobs, altered bytes, external references and untrusted signatures are rejected.

## Deployment boundaries

- Compose uses an internal network, loopback-only app port, no image pulls, named volumes, and operator-provided credentials. Import the already verified image digests into the local Docker engine before launch.
- Helm uses only pinned local registry references, an existing Secret with `postgres-password` and `n8n-encryption-key`, single-replica stateful PostgreSQL and app PVC, and network policies requiring a policy-enforcing CNI. The chart expects a compatible rootless PostgreSQL image (default UID 999) and NRJ8N image (UID 1000). The Kubernetes platform must enforce network policies; verify that separately.
- There is no public ingress or arbitrary workflow egress by default. Configure any approved sovereign internal access explicitly.
- Trusted signing keys, authenticated bundle registry and target/namespace authorization, actual GitOps reconciliation and independent readiness attestation are host integration responsibilities. The CI render check does not start a cluster or demonstrate a <90s cold boot.
