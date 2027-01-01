/**
 * The fingerprint a v0.8 decision must carry (content/0.8/protocol.md, *Proposals*, rule 8), read back from the
 * proposal at the Authority Server. For tests that only need a proposal decided. It proves nothing about the
 * fingerprint itself: a test about what was decided on works it out from the arguments (deferred-commitment,
 * exactly-once-execution, crash-window-resume, v08-approval-evidence).
 */
export async function fingerprintAt(asUrl: string, apiKey: string, proposalId: string): Promise<string> {
  const res = await fetch(`${asUrl}/api/proposals/${encodeURIComponent(proposalId)}`, { headers: { 'X-API-Key': apiKey } });
  const body = await res.json().catch(() => ({})) as { proposal?: { contentHash?: string } };
  if (!body.proposal?.contentHash) throw new Error(`proposal ${proposalId}: no contentHash (${res.status} ${JSON.stringify(body).slice(0, 300)})`);
  return body.proposal.contentHash;
}
