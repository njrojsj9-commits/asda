export const LEVEL_PRIORITY = {
  OWNER: 7,
  CO_OWNER: 6,
  SUPERVISION: 5,
  UPPER_ADMIN: 4,
  MID_ADMIN: 3,
  LOWER_ADMIN: 2,
  BAN_ONLY: 1,
  MEMBER: 0,
};

export function evaluateRoles(roleIds, dbMappings) {
  const safeRoles = Array.isArray(roleIds) ? roleIds : [];
  let bestLevel = 'MEMBER';
  let canIssueWarnings = false;
  let canCreateMemberServiceReport = false;
  let canSubmitTx = false;
  let hasBanOnlyRole = false;
  let hasSupervisionRole = false;

  for (const row of dbMappings) {
    if (!safeRoles.includes(row.role_id)) continue;

    if ((LEVEL_PRIORITY[row.permission_level] ?? 0) > (LEVEL_PRIORITY[bestLevel] ?? 0)) {
      bestLevel = row.permission_level;
    }
    if (row.permission_level === 'BAN_ONLY') hasBanOnlyRole = true;
    if (row.permission_level === 'SUPERVISION') hasSupervisionRole = true;
    if (row.can_issue_warnings) canIssueWarnings = true;
    if (row.can_create_member_service_report) canCreateMemberServiceReport = true;
    if (row.can_submit_tx) canSubmitTx = true;
  }

  // إذا كان العضو يملك رتبة Ban Team أو Ban Manager فقط (أو لم يرتقِ لمستوى أعلى منها)، يظهر له قسم الباندات فقط
  const bansOnlyMode = hasBanOnlyRole && bestLevel === 'BAN_ONLY';

  return {
    level: bestLevel,
    bansOnlyMode,
    canIssueBan: ['OWNER', 'CO_OWNER', 'SUPERVISION', 'BAN_ONLY'].includes(bestLevel) || hasBanOnlyRole,
    canViewSupervisionCases: ['OWNER', 'CO_OWNER', 'SUPERVISION'].includes(bestLevel) || hasSupervisionRole,
    canIssueWarnings,
    canCreateMemberServiceReport,
    canSubmitTx,
  };
}
