export interface MeshBinding {
	workspaceId: string;
	targetTenantId: string;
	grantId: string;
	grantVersion: string;
	expectedCurrentVersion: string | null;
	expectedCurrentDigest: string | null;
	billingAgreementRef: string | null;
}
export interface MeshArtifact {
	version: string;
	artifactDigest: string;
	policyDigest: string;
}
export interface MeshScopedReceipt {
	operationId: string;
	targetTenantId: string;
	workspaceId: string;
	grantId: string;
	grantVersion: string;
	templateVersion: string;
	artifactDigest: string;
	policyDigest: string;
	applied: boolean;
}

/** A retry may observe the original CAS binding or the exact desired artifact
 * already applied; no unrelated current version or grant may be substituted. */
export function sameMeshAuthorization(
	current: MeshBinding,
	stored: MeshBinding,
	template: MeshArtifact,
) {
	return (
		current.workspaceId === stored.workspaceId &&
		current.targetTenantId === stored.targetTenantId &&
		current.grantId === stored.grantId &&
		current.grantVersion === stored.grantVersion &&
		current.billingAgreementRef === stored.billingAgreementRef &&
		((current.expectedCurrentVersion === stored.expectedCurrentVersion &&
			current.expectedCurrentDigest === stored.expectedCurrentDigest) ||
			(current.expectedCurrentVersion === template.version &&
				current.expectedCurrentDigest === template.artifactDigest))
	);
}
export function matchesMeshReceipt(
	receipt: MeshScopedReceipt,
	operationId: string,
	grant: MeshBinding,
	template: MeshArtifact,
) {
	return (
		Object.is(receipt.applied, true) &&
		receipt.operationId === operationId &&
		receipt.targetTenantId === grant.targetTenantId &&
		receipt.workspaceId === grant.workspaceId &&
		receipt.grantId === grant.grantId &&
		receipt.grantVersion === grant.grantVersion &&
		receipt.templateVersion === template.version &&
		receipt.artifactDigest === template.artifactDigest &&
		receipt.policyDigest === template.policyDigest
	);
}
