import { redirect } from 'next/navigation';

// 0.9.0-rc.4: releases up to rc.3 printed `https://<domain>/setup` as the first-boot address. The owner bootstrap
// form lives on /login (shown while no user exists), so keep the old address working.
export default function SetupPage(): never {
  redirect('/login');
}
