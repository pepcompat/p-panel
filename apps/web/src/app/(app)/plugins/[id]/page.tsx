'use client';

import { useParams } from 'next/navigation';
import { PluginDetailView } from '@/components/p12/plugin-detail';

export default function Page() {
  const { id } = useParams<{ id: string }>();
  return <PluginDetailView id={id} />;
}
