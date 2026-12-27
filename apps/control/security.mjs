// How much an agent has proved at this service, from what the vendor's own log shows.
//
// This is a plain set of rules, not a score or a prediction. A visitor that fails to
// prove who it is never lowers the level of the agent it claims to be: anyone can put
// someone else's name on a bad pass.

export const WINDOW = 30 * 86400;
/** Worst first, which is also the order a vendor should look at them. */
export const LEVELS = ['risk', 'watch', 'basic', 'good', 'strong', 'stopped'];

// Signs that a pass or a signature is not what it claims to be.
const FAKE = new Set(['HLM_1001', 'HLM_1003', 'HLM_1005', 'HLM_2004', 'HLM_3003', 'HLM_4002', 'HLM_4003', 'HLM_4005', 'HLM_4010', 'HLM_4011', 'REQUEST_UNSIGNED', 'REQUEST_SIGNATURE']);
// Real agents asking for more than they were given. Codes left out say more about the vendor or the clock.
const BEYOND = new Set(['HLM_4012', 'HLM_5001', 'HLM_5002', 'HLM_5003', 'HLM_7001', 'HLM_7002']);

const at = (v) => (v.where ? `At ${v.where}: ${v.reason}` : v.reason);

/** `visits` are newest first. Each needs `at`, `outcome`, `code`, `flags`, `signed` and `closed`. */
export function levelOf({ visits, stopped }, now) {
  if (stopped) return { level: 'stopped', why: stopped };
  const recent = visits.filter((v) => v.at > now - WINDOW);
  const refused = recent.filter((v) => v.outcome === 'refused');
  const fake = refused.find((v) => FAKE.has(v.code));
  if (fake) return { level: 'risk', why: at(fake) };
  const beyond = refused.filter((v) => BEYOND.has(v.code) && !v.closed);
  if (beyond.length) return { level: 'watch', why: at(beyond[0]) };
  if (recent.some((v) => v.flags?.includes('Many places in a minute'))) return { level: 'watch', why: 'It visited many places within a minute.' };
  const admitted = recent.filter((v) => v.outcome === 'admitted');
  if (admitted.some((v) => v.signed)) return { level: 'strong', why: 'It passed a barricade and signed the request itself.' };
  if (admitted.length) return { level: 'good', why: 'It passed a barricade with a full pass. It has not signed a request here yet.' };
  return { level: 'basic', why: recent.length ? 'It showed a pass while roaming. No barricade has checked it in full.' : 'It has not visited in the last 30 days.' };
}

/** Outside visitors have no pass, so only their provider's signature speaks for them. */
export function outsiderLevel({ known, refused }) {
  if (known) return { level: 'basic', why: 'Its provider signs its visits. No person answers for it here.' };
  return refused
    ? { level: 'risk', why: 'Visitors with no proof tried a barricade and were refused.' }
    : { level: 'watch', why: 'These visitors showed nothing that says who they are. They cannot be told apart.' };
}
