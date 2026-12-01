import { Suspense } from 'react';
import { AiMcpView } from '@/components/p13/ai-mcp-view';

export const metadata = { title: 'AI & MCP' };

export default function Page() {
  return (
    <Suspense fallback={null}>
      <AiMcpView />
    </Suspense>
  );
}
