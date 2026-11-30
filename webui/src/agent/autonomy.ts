export type ApprovalMode = "request" | "full_access";

/** What the workbench is actually doing, which is not always one of the two switches. */
export type ApprovalState = ApprovalMode | "custom";

export type ApprovalGrants = {
  /** Tools the policy lets run without a human, remembered grants included. */
  tools: number;
  /** Write effect classes that run without a human. */
  effects: string[];
  unattended: boolean;
};

export type ApprovalView = { state: ApprovalState; grants: ApprovalGrants };

export type AutonomyPolicyView = {
  mode?: string;
  unattended?: boolean;
  auto_approve_effects?: string[];
  auto_approve_tools?: string[];
  never_auto_approve?: string[];
};

export type AutonomyResponse = {
  ok?: boolean;
  mode?: string;
  policy?: AutonomyPolicyView;
};

const NO_GRANTS: ApprovalGrants = { tools: 0, effects: [], unattended: false };

/**
 * Collapse the server policy into what the operator should be told.
 *
 * The two switches are targets, not states: the shipped default grants
 * `state_change` plus 32 file-write tools while reporting `mode = request`,
 * because the policy is narrower than full access. Showing that as "request"
 * told the operator every write waits for them while most did not. A policy
 * with any grant therefore reports `custom`, and the grants travel with it so
 * the UI can say what is open instead of implying nothing is.
 */
export function readApproval(payload: AutonomyResponse | null | undefined): ApprovalView {
  const policy = payload?.policy;
  const tools = policy?.auto_approve_tools?.length ?? 0;
  const effects = policy?.auto_approve_effects ?? [];
  const grants: ApprovalGrants = {
    tools,
    effects,
    unattended: Boolean(policy?.unattended ?? (tools > 0 || effects.length > 0)),
  };
  const raw = payload?.mode ?? policy?.mode;
  if (raw === "full_access") return { state: "full_access", grants };
  if (effects.includes("state_change") && effects.includes("file_write")) {
    return { state: "full_access", grants };
  }
  if (grants.tools > 0 || effects.length > 0) return { state: "custom", grants };
  return { state: "request", grants: NO_GRANTS };
}
