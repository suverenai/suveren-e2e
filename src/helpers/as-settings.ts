/**
 * The settings a source-mode Authority Server (`next start` from the checkout) runs with: suveren.ai's own
 * production settings, so the suite keeps testing the server it tested before the Authority Server's default
 * became one company (suveren-authority-server README, "Settings").
 *
 * Profiles still come from the local hap-profiles checkout (local-profiles.ts, SUVEREN_PROFILE_SOURCE=bundled),
 * not from GitHub. The image mode (as-image.ts) runs the image's own one-company defaults and uses none of this.
 */
export const HOSTED_LIKE_AS_ENV: Record<string, string> = {
  // Several companies on one server: public registration, Personal workspaces, own teams.
  SUVEREN_MULTI_COMPANY: 'on',
  // The behaviours that are not about the number of companies, at the values suveren.ai sets.
  SUVEREN_ISSUER_NAME: 'suveren.ai',
  SUVEREN_AS_VERIFIER: 'did:web:suveren.ai',
  NEXT_PUBLIC_SITE_URL: 'https://www.suveren.ai',
  SUVEREN_TRUSTED_PROXY: 'vercel',
  SUVEREN_SEARCH_INDEXING: 'on',
  SUVEREN_PRODUCT_SITE: 'on',
  SUVEREN_VAPID_SUBJECT: 'https://suveren.ai',
};
