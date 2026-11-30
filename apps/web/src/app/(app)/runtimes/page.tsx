import { Suspense } from 'react';
import { RuntimesView } from '@/components/p12/runtimes-view';

export const metadata = { title: 'Runtimes' };

export default function Page() {
  return (
    <Suspense fallback={null}>
      <RuntimesView />
    </Suspense>
  );
}
