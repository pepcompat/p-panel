/** Single source of truth for release-specific strings on the site. Bump VERSION on each release. */
export const VERSION = '0.9.0-rc.3';
export const RELEASE_LABEL = 'release candidate';
export const REPO_URL = 'https://github.com/pepcompat/p-panel';
export const RELEASES_URL = `${REPO_URL}/releases`;
export const DOCS_EDIT_BASE = `${REPO_URL}/edit/main/apps/site/src/content/docs`;
export const SITE_NAME = 'pPanel';
export const SITE_DESCRIPTION =
  'pPanel is a self-hosted control panel for your own Linux fleet: servers, Nginx, deploys, logs and backups, with approvals and audit built in.';

export const INSTALL_SCRIPT_URL = `${REPO_URL}/releases/download/v${VERSION}/get-ppanel.sh`;
export const INSTALL_COMMAND = `curl -fsSLO ${INSTALL_SCRIPT_URL} && sudo bash get-ppanel.sh --domain panel.example.com --tls internal --install-docker`;

export function editUrl(slug: string): string {
  return `${DOCS_EDIT_BASE}/${slug}.md`;
}
