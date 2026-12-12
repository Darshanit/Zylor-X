export interface CloudTrailRecord {
  eventID: string;
  eventTime: string;
  eventSource: string;
  eventName: string;
  awsRegion?: string;
  recipientAccountId?: string;
  readOnly?: boolean;
  errorCode?: string;
  errorMessage?: string;
  userIdentity?: {
    type?: string;
    arn?: string;
    principalId?: string;
    sessionContext?: { sessionIssuer?: { arn?: string; userName?: string } };
  };
  requestParameters?: unknown;
  responseElements?: unknown;
}

export interface EffectSpec {
  /** IAM-style action, must exist in the catalog (e.g. "s3:CreateBucket"). */
  action: string;
  /** ARN glob patterns this effect may touch. */
  resources: string[];
  /** Maximum number of successful calls. Omitted = unlimited. */
  maxCount?: number;
  /**
   * For actions that send a policy document (iam:CreateRole trust policy, iam:PutRolePolicy,
   * s3:PutBucketPolicy): sha256 of the RFC 8785 canonical JSON of the exact document approved.
   * A call carrying any other document does not match this effect.
   */
  documentSha256?: string;
  /**
   * For iam:AttachRolePolicy (required there): the managed policy ARNs that may be attached. The
   * session policy enforces it with the iam:PolicyARN condition and the reconciler checks it.
   */
  policyArns?: string[];
  /**
   * The resources did not exist when the contract was approved (their ids are only known after
   * creation), so `resources` holds a type-wide pattern. Calls under this effect may only touch
   * resources that were created by this contract's own session; anything else is unattested.
   */
  newResourcesOnly?: boolean;
}

export interface Contract {
  schema: "zylorx/v1";
  id: string;
  createdAt: string;
  notBefore: string;
  expiresAt: string;
  requester: { id: string; kind: "human" | "pipeline" | "agent" };
  target: { accountId: string; region: string; roleArn: string };
  intent: string;
  effects: EffectSpec[];
  source?: {
    type: "terraform-plan";
    /** sha256 of plan.json, the readable plan the effects were derived from. */
    planSha256: string;
    /** sha256 of the saved binary plan that `terraform apply` will run (it carries its own configuration). */
    tfplanSha256?: string;
    /** sha256 of the provider lock file the plan was made with. */
    lockSha256?: string;
    repo?: string;
    commit?: string;
  };
  /**
   * Identifier of this change, known before planning and written by Terraform as the
   * `zylorx-change` tag on the resources it creates. The broker then limits newResourcesOnly
   * effects to resources carrying that tag, so AWS itself refuses calls on any other resource.
   */
  changeId?: string;
}

export interface ContractSignature {
  keyId: string;
  role: "requester" | "approver";
  signedAt: string;
  signature: string;
}

export interface SignedContract {
  contract: Contract;
  /** sha256 of the canonical contract. */
  contractHash: string;
  signatures: ContractSignature[];
}

export interface TrustedKey {
  keyId: string;
  role: "requester" | "approver" | "broker" | "evidence";
  publicKeyPem: string;
}

export interface TrustStore {
  keys: TrustedKey[];
}
