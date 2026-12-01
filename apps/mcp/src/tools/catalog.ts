import { MCP_TOOL_NAMES } from '@ppanel/shared-contracts';
import { deployTools } from './deploy';
import { fleetTools } from './fleet';
import { observeTools } from './observe';
import { opsTools } from './ops';
import type { ToolDefinition } from './types';

/** Every P13 tool, in the order of the shared catalog. */
export const TOOLS: readonly ToolDefinition[] = (() => {
  const all = [...fleetTools, ...deployTools, ...observeTools, ...opsTools] as ToolDefinition[];
  const byName = new Map(all.map((t) => [t.name, t]));
  if (byName.size !== all.length) throw new Error('duplicate MCP tool name');
  const missing = MCP_TOOL_NAMES.filter((n) => !byName.has(n));
  if (missing.length) throw new Error(`MCP tools not implemented: ${missing.join(', ')}`);
  return MCP_TOOL_NAMES.map((n) => byName.get(n) as ToolDefinition);
})();

export const TOOLS_BY_NAME: ReadonlyMap<string, ToolDefinition> = new Map(
  TOOLS.map((t) => [t.name, t]),
);
