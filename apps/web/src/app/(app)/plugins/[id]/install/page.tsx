'use client';

import { Suspense } from 'react';
import { useParams } from 'next/navigation';
import { InstallWizard } from '@/components/p12/install-wizard';

export default function Page() {
  const { id } = useParams<{ id: string }>();
  return (
    <Suspense fallback={null}>
      <InstallWizard pluginId={id} />
    </Suspense>
  );
}
