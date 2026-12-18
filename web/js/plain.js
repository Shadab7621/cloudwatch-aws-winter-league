// One plain sentence per audit row, so a reader who is not a cloud engineer still knows what happened.
const KINDS = {
  's3-public': {
    risk: 'Anyone on the internet could have been able to read what is stored in this bucket.',
    fix: 'Public access is now blocked, so only people you allow can reach it.',
  },
  'ssh-open': {
    risk: 'Anyone on the internet could have tried to log in to servers that use this security group.',
    fix: 'The rule that allowed it was removed. Other rules were left alone.',
  },
  'ports-open': {
    risk: 'Anyone on the internet could have tried to reach a remote-desktop or database port on servers that use this security group.',
    fix: 'The rule that allowed it was removed. Other rules were left alone.',
  },
  'dynamodb-pitr': {
    risk: 'If data in this table were deleted or overwritten by mistake, it could not have been rolled back.',
    fix: 'Point-in-time recovery is now on, so the table can be restored to any moment in the last 35 days.',
  },
};

/** outcome is 'fixed', 'skipped', 'failed' or 'open'; skippedMessage is the audit row's own text. */
export function plain(kind, outcome, skippedMessage = '') {
  const k = KINDS[kind];
  if (outcome === 'fixed') return k ? `${k.risk} ${k.fix}` : 'The problem was found and fixed automatically.';
  if (outcome === 'skipped') {
    return /exempt/i.test(skippedMessage)
      ? 'This resource carries the cloudwatch-exempt tag, so the engine saw the problem and deliberately left it alone.'
      : `Nothing needed changing. ${skippedMessage}`.trim();
  }
  if (outcome === 'failed') return 'The fix did not go through. It is retried automatically, and an alarm email goes to the owner.';
  return 'The problem was detected and the automatic fix is on its way.';
}
