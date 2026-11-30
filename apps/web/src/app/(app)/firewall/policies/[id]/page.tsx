'use client';

import { useParams } from 'next/navigation';
import { PolicyDetail } from '@/components/p11/policy-detail';

export default function Page() {
  const { id } = useParams<{ id: string }>();
  return <PolicyDetail id={id} />;
}
