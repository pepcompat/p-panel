import { Suspense } from 'react';
import { FirewallView } from '@/components/p11/firewall-view';

export const metadata = { title: 'Firewall' };

export default function Page() {
  return (
    <Suspense fallback={null}>
      <FirewallView />
    </Suspense>
  );
}
