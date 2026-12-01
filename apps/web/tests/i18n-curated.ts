/**
 * P14-02 shared by the TH parity unit test and the TH Playwright pass: which EN message keys count as
 * everyday UI copy that must be translated (common.*, nav.*, *.title and common button words).
 */
import { en, type MessageKey } from '../src/i18n/en';
import { th } from '../src/i18n/th';

/** common UI words that always have a Thai translation */
export const COMMON_EN_WORDS = new Set([
  'Cancel',
  'Save',
  'Retry',
  'Close',
  'Back',
  'Next',
  'Previous',
  'Search',
  'Delete',
  'Create',
  'Edit',
  'Refresh',
  'Sign out',
  'Confirm',
  'Continue',
  'Apply',
  'Approve',
  'Reject',
  'Remove',
  'Add',
  'Loading…',
  'Submit',
  'Done',
  'Yes',
  'No',
  'Open',
  'Copy',
  'Copied',
  'Settings',
  'Overview',
  'Status',
  'Name',
  'Actions',
  'Details',
  'Filter',
  'Clear',
  'Reset',
  'Enabled',
  'Disabled',
  'Unknown',
  'None',
  'All',
  'Error',
  'Warning',
  'Failed',
  'Pending',
  'Running',
  'Online',
  'Offline',
  'Stopped',
  'Healthy',
  'Unhealthy',
  'Revoke',
  'Rotate',
  'Install',
  'Uninstall',
  'Upgrade',
  'Restore',
  'Download',
  'Upload',
  'View',
  'Show',
  'Hide',
  'Language',
  'Theme',
  'Version',
  'Created',
  'Updated',
  'Description',
  'Reason',
  'Owner',
  'Role',
  'Users',
  'Email',
  'Password',
  'Required',
  'Optional',
  'Never',
]);

export function curatedKey(k: string): boolean {
  const v = en[k as MessageKey];
  return (
    k.startsWith('common.') || k.startsWith('nav.') || /\.title$/.test(k) || COMMON_EN_WORDS.has(v)
  );
}

/**
 * EN labels that must not appear as an element's own text in TH mode: curated keys whose TH differs,
 * minus any string that is itself some TH value (a loanword used elsewhere is not a leftover).
 */
export function thDenylist(): string[] {
  const thValues = new Set(Object.values(th));
  const out = new Set<string>();
  for (const k of Object.keys(en) as MessageKey[]) {
    const v = en[k];
    if (!curatedKey(k) || !th[k] || th[k] === v || !/[A-Za-z]/.test(v) || /\{\w+\}/.test(v))
      continue;
    if (!thValues.has(v)) out.add(v);
  }
  return [...out];
}
