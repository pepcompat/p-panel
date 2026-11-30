import { Suspense } from 'react';
import { RolloutWizard } from '@/components/p11/rollout-wizard';

export const metadata = { title: 'New firewall rollout' };

export default function Page() {
  return (
    <Suspense fallback={null}>
      <RolloutWizard />
    </Suspense>
  );
}
