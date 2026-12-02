/** 0.9.0-rc.4 (users). Spread into `en` / `th`; the TH record is typed complete. */
export const p14cUsersEn = {
  'p14c.users.subtitle':
    'Role bindings are scoped: global ⊇ environment ⊇ server. Authorization is enforced by the Center; this page adds users and manages their bindings.',
  'p14c.users.add': '+ Add user',
  'p14c.users.createTitle': 'Add user',
  'p14c.users.createBody':
    'The account is created with the initial password you set here. Share it with the person over a secure channel.',
  'p14c.users.displayName': 'Display name',
  'p14c.users.email': 'Email',
  'p14c.users.password': 'Initial password',
  'p14c.users.passwordRule': 'At least {min} characters (at most {max}).',
  'p14c.users.initialRole': 'Initial role (optional)',
  'p14c.users.noRole': 'No role yet',
  'p14c.users.noRoleHint': 'Without a role binding the user has no permissions until you add one.',
  'p14c.users.mfaNotice':
    'They will be asked to set up two-factor authentication when they first sign in.',
  'p14c.users.create': 'Create user',
  'p14c.users.created': 'User {email} created',
  'p14c.users.err.displayName': 'Enter a display name (up to 100 characters).',
  'p14c.users.err.email': 'Enter a valid email address.',
  'p14c.users.err.scopeId': 'Choose or enter a scope target.',
  'p14c.users.err.emailTaken': 'A user with this email already exists.',
  'p14c.users.err.stepUp':
    'The 2FA confirmation was not accepted. Enter a fresh code and try again.',
} as const;

export type P14cUsersKey = keyof typeof p14cUsersEn;

export const p14cUsersTh: Record<P14cUsersKey, string> = {
  'p14c.users.subtitle':
    'role binding มี scope: global ⊇ environment ⊇ server Center เป็นผู้บังคับใช้สิทธิ์ หน้านี้ใช้เพิ่มผู้ใช้และจัดการ binding ของผู้ใช้',
  'p14c.users.add': '+ เพิ่มผู้ใช้',
  'p14c.users.createTitle': 'เพิ่มผู้ใช้',
  'p14c.users.createBody': 'บัญชีจะถูกสร้างพร้อมรหัสผ่านเริ่มต้นที่ตั้งไว้ที่นี่ โปรดส่งรหัสผ่านให้ผู้ใช้ผ่านช่องทางที่ปลอดภัย',
  'p14c.users.displayName': 'ชื่อที่แสดง',
  'p14c.users.email': 'อีเมล',
  'p14c.users.password': 'รหัสผ่านเริ่มต้น',
  'p14c.users.passwordRule': 'อย่างน้อย {min} ตัวอักษร (ไม่เกิน {max})',
  'p14c.users.initialRole': 'บทบาทเริ่มต้น (ไม่บังคับ)',
  'p14c.users.noRole': 'ยังไม่กำหนดบทบาท',
  'p14c.users.noRoleHint': 'หากไม่มี role binding ผู้ใช้จะไม่มีสิทธิ์ใด ๆ จนกว่าคุณจะเพิ่มให้',
  'p14c.users.mfaNotice': 'ผู้ใช้จะถูกขอให้ตั้งค่าการยืนยันตัวตนสองขั้นตอนเมื่อเข้าสู่ระบบครั้งแรก',
  'p14c.users.create': 'สร้างผู้ใช้',
  'p14c.users.created': 'สร้างผู้ใช้ {email} แล้ว',
  'p14c.users.err.displayName': 'กรอกชื่อที่แสดง (ไม่เกิน 100 ตัวอักษร)',
  'p14c.users.err.email': 'กรอกอีเมลให้ถูกต้อง',
  'p14c.users.err.scopeId': 'เลือกหรือกรอกเป้าหมายของ scope',
  'p14c.users.err.emailTaken': 'มีผู้ใช้ที่ใช้อีเมลนี้อยู่แล้ว',
  'p14c.users.err.stepUp': 'การยืนยัน 2FA ไม่ผ่าน กรุณากรอกรหัสใหม่แล้วลองอีกครั้ง',
};
