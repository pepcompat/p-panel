import { Suspense } from 'react';
import { ApprovalInbox } from '@/components/p13/approval-inbox';

export const metadata = { title: 'Approvals' };

export default function Page() {
  return (
    <Suspense fallback={null}>
      <ApprovalInbox />
    </Suspense>
  );
}
