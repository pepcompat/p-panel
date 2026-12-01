/**
 * P14 messages (locale coverage sweep): strings that used to be hard-coded in components, plus the
 * UX-parity labels added in P14. Spread into `en` / `th`; the TH record is typed complete.
 */
export const p14En = {
  'p14.users.stepUpHint':
    'Changing who can do what needs a fresh code from your authenticator app (asked every time).',
  'p14.droplet': 'droplet {id}',
  'p14.cronUtc': '{label} ({cron} UTC)',
  'p14.dockerVersions': 'engine {engine} · compose {compose}',
  'p14.jobShort': 'job {id}',
  'p14.noSampleLines': '— no sample lines for this server —',
  'p14.destructive': 'destructive',
  'p14.pagination': 'Pagination',
  'p14.commitShaPlaceholder': '40 hex, e.g. 3f9c2a…',
  'p14.imageRefPlaceholder': 'sha256:… or v1.4.2',
  'p14.pageNotFound': 'This page does not exist.',
  'p14.path.publicNotAllowed': 'Private-only · public path not allowed',
  'p14.appr.revisions': 'Nginx revisions awaiting approval ({n})',
  'p14.appr.revisionsEmpty': 'No Nginx revision is waiting for approval.',
  'p14.appr.revisionsNote':
    'Collected from each Nginx application. Review the diff and approve with 2FA on the application’s Nginx tab.',
  'p14.appr.truncated': 'Only the first {n} Nginx applications were checked.',
  'p14.appr.col.app': 'Application',
  'p14.appr.col.revision': 'Revision',
  'p14.appr.col.requested': 'Requested',
  'p14.appr.review': 'Review',
} as const;

export type P14Key = keyof typeof p14En;

export const p14Th: Record<P14Key, string> = {
  'p14.users.stepUpHint': 'การเปลี่ยนสิทธิ์ผู้ใช้ต้องยืนยันด้วยรหัสใหม่จากแอป Authenticator ทุกครั้ง',
  'p14.droplet': 'droplet {id}',
  'p14.cronUtc': '{label} ({cron} UTC)',
  'p14.dockerVersions': 'engine {engine} · compose {compose}',
  'p14.jobShort': 'งาน {id}',
  'p14.noSampleLines': '— ไม่มีบรรทัดตัวอย่างสำหรับเซิร์ฟเวอร์นี้ —',
  'p14.destructive': 'อันตราย',
  'p14.pagination': 'การแบ่งหน้า',
  'p14.commitShaPlaceholder': 'hex 40 ตัว เช่น 3f9c2a…',
  'p14.imageRefPlaceholder': 'sha256:… หรือ v1.4.2',
  'p14.pageNotFound': 'ไม่มีหน้านี้',
  'p14.path.publicNotAllowed': 'Private-only · ไม่อนุญาตเส้นทางสาธารณะ',
  'p14.appr.revisions': 'Revision ของ Nginx ที่รออนุมัติ ({n})',
  'p14.appr.revisionsEmpty': 'ไม่มี revision ของ Nginx ที่รออนุมัติ',
  'p14.appr.revisionsNote': 'รวบรวมจากแอป Nginx แต่ละตัว ตรวจ diff และอนุมัติด้วย 2FA ที่แท็บ Nginx ของแอป',
  'p14.appr.truncated': 'ตรวจเฉพาะแอป Nginx {n} ตัวแรก',
  'p14.appr.col.app': 'แอปพลิเคชัน',
  'p14.appr.col.revision': 'Revision',
  'p14.appr.col.requested': 'ขอเมื่อ',
  'p14.appr.review': 'ตรวจทาน',
};
