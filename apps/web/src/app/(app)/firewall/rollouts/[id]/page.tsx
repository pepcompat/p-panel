'use client';

import { useParams } from 'next/navigation';
import { RolloutDetail } from '@/components/p11/rollout-detail';

export default function Page() {
  const { id } = useParams<{ id: string }>();
  return <RolloutDetail id={id} />;
}
