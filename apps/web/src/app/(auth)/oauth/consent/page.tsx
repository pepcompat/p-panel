import { Suspense } from 'react';
import type { Metadata } from 'next';
import { ConsentView } from '@/components/p13/consent-view';

export const metadata: Metadata = { title: 'Authorize an AI client' };

export default function OAuthConsentPage() {
  return (
    <Suspense fallback={null}>
      <ConsentView />
    </Suspense>
  );
}
