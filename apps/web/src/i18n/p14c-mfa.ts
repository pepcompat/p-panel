/** 0.9.0-rc.4 (mfa). Spread into `en` / `th`; the TH record is typed complete. */
export const p14cMfaEn = {
  'p14cMfa.required':
    'This Center requires two-factor authentication. Set it up to continue; until then the rest of pPanel is locked for your account.',
  'p14cMfa.redirecting': 'Two-factor authentication is required. Opening setup…',
} as const;

export type P14cMfaKey = keyof typeof p14cMfaEn;

export const p14cMfaTh: Record<P14cMfaKey, string> = {
  'p14cMfa.required':
    'Center นี้บังคับใช้การยืนยันตัวตนสองขั้นตอน ตั้งค่าให้เสร็จเพื่อใช้งานต่อ ระหว่างนี้ส่วนอื่นของ pPanel จะถูกล็อกสำหรับบัญชีของคุณ',
  'p14cMfa.redirecting': 'ต้องใช้การยืนยันตัวตนสองขั้นตอน กำลังเปิดหน้าตั้งค่า…',
};
