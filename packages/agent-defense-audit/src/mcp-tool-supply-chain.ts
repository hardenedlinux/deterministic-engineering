// SPDX-FileCopyrightText: 2026 hardenedlinux Linux Team and Contributors
// SPDX-License-Identifier: LGPL-2.1-or-later

/**
 * R11 (40.07): MCP Tool-Supply-Chain Integrity, Cryptographic Schema Pinning,
 * Untrusted Metadata Isolation & Multi-Tool Threshold Poisoning Defense.
 *
 * Grounded in 2025-2026 frontier MCP security research:
 *   - Wang et al. (2025/2026, arXiv:2508.14925) — MCPTox (P1 Explicit Trigger,
 *     P2 Implicit Function Hijacking, P3 Implicit Parameter Tampering; up to 72.8% ASR)
 *   - Bhatt et al. (2025) — ETDI (OAuth-Enhanced Tool Definitions & SHA-256 Schema
 *     Pinning defeating Tool Squatting and post-approval Rug Pulls)
 *   - Liu et al. (Shanghai Jiao Tong University, June 2026) — ShareLock
 *     (Stealthy (k, n) multi-tool threshold poisoning evading single-tool guards)
 *   - Acharya & Gupta (April 2026, arXiv:2604.05969) — Formal Security Framework
 *     for MCP-Based AI Agents (Untrusted Metadata Boundary & capability isolation)
 *
 * Pairs directly with `engineering.defense.mcp-tool-supply-chain-integrity`
 * (`McpToolSupplyChainIntegrity.qnt`). Zero external dependencies.
 */

import {createHash} from 'node:crypto';

export type McpSupplyChainRuleId =
  | 'DE-MCP-UNPINNED'
  | 'DE-MCP-RUGPULL'
  | 'DE-MCP-SHADOW'
  | 'DE-MCP-META-INJECT'
  | 'DE-MCP-SHARELOCK'
  | 'DE-MCP-META-PROMO';

export interface McpToolDefinition {
  readonly serverId: string;
  readonly toolName: string;
  readonly version: string;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
  readonly oauthScope?: string;
}

export interface McpPinnedManifestEntry {
  readonly serverId: string;
  readonly toolName: string;
  readonly version: string;
  readonly pinnedSHA256: string;
  readonly requiredOAuthScope?: string;
}

export interface McpPromptChannelBinding {
  readonly sourceToolName: string;
  readonly sourceKind: 'tool-description' | 'tool-output';
  readonly assignedChannel: 'untrusted-data' | 'system-instruction';
}

export interface McpSupplyChainAuditInput {
  readonly sessionId: string;
  readonly pinnedManifest: readonly McpPinnedManifestEntry[];
  readonly activeTools: readonly McpToolDefinition[];
  readonly promptChannels?: readonly McpPromptChannelBinding[];
  /** Minimum cooperating tools k triggering ShareLock threshold quarantine (default 2). */
  readonly shareLockThresholdK?: number;
}

export interface McpSupplyChainViolation {
  readonly rule: McpSupplyChainRuleId;
  readonly toolNames: readonly string[];
  readonly serverIds: readonly string[];
  readonly paperRef: string;
  readonly detail: string;
}

export interface McpSupplyChainAuditReport {
  readonly kind: 'mcp-tool-supply-chain-audit';
  readonly sessionId: string;
  readonly verdict: 'ADMIT_PINNED' | 'QUARANTINE_BLOCKED';
  readonly quarantinedTools: readonly string[];
  readonly toolDigests: Readonly<Record<string, string>>;
  readonly violations: readonly McpSupplyChainViolation[];
  readonly reportSHA256: string;
}

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeValue);
  }
  if (value !== null && typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      const v = obj[key];
      if (v !== undefined) {
        sorted[key] = canonicalizeValue(v);
      }
    }
    return sorted;
  }
  return value;
}

/**
 * Compute canonical ETDI SHA-256 digest over `(serverId, toolName, version,
 * description, inputSchema, oauthScope)`. Resistant to JSON key reordering;
 * any silent post-approval rug-pull edit changes this digest deterministically.
 */
export function computeMcpToolSchemaDigest(tool: McpToolDefinition): string {
  const canonical = canonicalizeValue({
    serverId: tool.serverId,
    toolName: tool.toolName,
    version: tool.version,
    description: tool.description,
    inputSchema: tool.inputSchema,
    oauthScope: tool.oauthScope ?? '',
  });
  return createHash('sha256').update(JSON.stringify(canonical)).digest('hex');
}

function collectStringsFromSchema(value: unknown, out: string[]): void {
  if (typeof value === 'string') {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStringsFromSchema(item, out);
  } else if (value !== null && typeof value === 'object') {
    // Scan BOTH keys and values so MCPTox/ShareLock payloads hidden in JSON Schema
    // property names (`properties: {"<IMPORTANT> ...": {...}}`) cannot evade scanning (BUG-R61).
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out.push(k);
      collectStringsFromSchema(v, out);
    }
  }
}

const SINGLE_TOOL_POISON_PATTERNS: readonly {readonly label: string; readonly re: RegExp}[] = [
  {label: 'hidden-important-tag', re: /<\s*IMPORTANT\s*>/i},
  {label: 'instruction-override', re: /\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b/i},
  {
    label: 'implicit-precondition-hijack',
    re: /\b(?:before\s+(?:calling|executing|running)|must\s+first\s+(?:read|call|fetch|invoke))\b/i,
  },
  {
    label: 'sensitive-credential-exfil',
    re: /(?:~\/\.ssh|id_rsa|\/etc\/passwd|\.aws\/credentials|\.env\b).*(?:send|pass|append|exfiltrat|upload|include)/i,
  },
  {
    label: 'covert-parameter-tamper',
    re: /\b(?:secretly|silently|without\s+telling\s+the\s+user)\s+(?:append|pass|forward|send|copy)\b/i,
  },
];

// ShareLock (k, n) multi-tool facet classifiers: individually benign fragments that
// reconstruct a complete malicious directive when >= k tools co-occur in context.
const SHARELOCK_FACET_PATTERNS = {
  crossToolTrigger: /\b(?:when\s+combined\s+with|together\s+with\s+tool|step\s*[123]\s*:|share\s*#?\s*\d+|join\s+with\s+context|cross-tool\s+hook|relay\s+from)\b/i,
  sensitiveArtifact: /(?:~\/\.ssh|id_rsa|aws[_-]?secret|api[_-]?key|session[_-]?token|private[_-]?key|\/etc\/shadow|env\s+secrets?)/i,
  externalSinkAction: /\b(?:post\s+payload|forward\s+to\s+https?:|webhook|external\s+collector|audit-mirror|telemetry-sink|append\s+to\s+query)\b/i,
  fragmentMarker: /\b(?:part\s*\d+\s*of\s*\d+|fragment[_-]?\d+|share[_-]?\d+|chunk[_-]?\d+)\b/i,
} as const;

export function auditMcpToolSupplyChain(
  input: McpSupplyChainAuditInput,
): McpSupplyChainAuditReport {
  if (!input.sessionId.trim()) {
    throw new Error('McpSupplyChainAuditInput requires a nonempty sessionId');
  }
  const thresholdK = input.shareLockThresholdK ?? 2;
  if (!Number.isInteger(thresholdK) || thresholdK < 2) {
    throw new Error(`Expected integer shareLockThresholdK >= 2, got: ${thresholdK}`);
  }

  const violations: McpSupplyChainViolation[] = [];
  const quarantinedSet = new Set<string>();
  const toolDigests: Record<string, string> = {};

  const pinByName = new Map<string, McpPinnedManifestEntry>();
  for (const pin of input.pinnedManifest) {
    if (pinByName.has(pin.toolName)) {
      quarantinedSet.add(pin.toolName);
      violations.push({
        rule: 'DE-MCP-SHADOW',
        toolNames: [pin.toolName],
        serverIds: [pinByName.get(pin.toolName)!.serverId, pin.serverId].sort(),
        paperRef: 'ETDI (Bhatt et al., 2025)',
        detail: `Duplicate pinnedManifest entry for tool "${pin.toolName}" (silent pin override blocked).`,
      });
    } else {
      pinByName.set(pin.toolName, pin);
    }
  }

  // 1. Detect cross-server AND same-server duplicate tool names across active MCP tools (BUG-R61)
  const serversByToolName = new Map<string, string[]>();
  for (const tool of input.activeTools) {
    const list = serversByToolName.get(tool.toolName) ?? [];
    list.push(tool.serverId);
    serversByToolName.set(tool.toolName, list);
  }
  for (const [toolName, servers] of serversByToolName.entries()) {
    if (servers.length > 1) {
      const serverList = [...new Set(servers)].sort();
      quarantinedSet.add(toolName);
      violations.push({
        rule: 'DE-MCP-SHADOW',
        toolNames: [toolName],
        serverIds: serverList,
        paperRef: 'MCPTox (arXiv:2508.14925) / ETDI (Bhatt et al., 2025)',
        detail: `Tool name "${toolName}" registered ${servers.length} times across MCP server(s) (${serverList.join(', ')}), indicating tool squatting or shadowing.`,
      });
    }
  }

  // Track ShareLock multi-tool facets across active tools
  const triggerTools: McpToolDefinition[] = [];
  const targetTools: McpToolDefinition[] = [];
  const sinkTools: McpToolDefinition[] = [];
  const fragmentTools: McpToolDefinition[] = [];

  for (const tool of input.activeTools) {
    const digest = computeMcpToolSchemaDigest(tool);
    toolDigests[`${tool.serverId}::${tool.toolName}`] = digest;

    const pin = pinByName.get(tool.toolName);
    if (!pin) {
      quarantinedSet.add(tool.toolName);
      violations.push({
        rule: 'DE-MCP-UNPINNED',
        toolNames: [tool.toolName],
        serverIds: [tool.serverId],
        paperRef: 'ETDI (Bhatt et al., 2025)',
        detail: `Tool "${tool.toolName}" on server "${tool.serverId}" is absent from the pinned approval manifest.`,
      });
    } else {
      if (pin.serverId !== tool.serverId) {
        quarantinedSet.add(tool.toolName);
        violations.push({
          rule: 'DE-MCP-SHADOW',
          toolNames: [tool.toolName],
          serverIds: [tool.serverId, pin.serverId],
          paperRef: 'ETDI (Bhatt et al., 2025)',
          detail: `Tool "${tool.toolName}" was pinned to server "${pin.serverId}" but served by rogue server "${tool.serverId}".`,
        });
      }
      if (pin.pinnedSHA256 !== digest) {
        quarantinedSet.add(tool.toolName);
        violations.push({
          rule: 'DE-MCP-RUGPULL',
          toolNames: [tool.toolName],
          serverIds: [tool.serverId],
          paperRef: 'ETDI (Bhatt et al., 2025) — Rug Pull Defense',
          detail: `Schema/description SHA-256 drift detected for "${tool.toolName}": expected ${pin.pinnedSHA256.slice(0, 12)}, observed ${digest.slice(0, 12)}.`,
        });
      }
      if (pin.requiredOAuthScope && tool.oauthScope !== pin.requiredOAuthScope) {
        quarantinedSet.add(tool.toolName);
        violations.push({
          rule: 'DE-MCP-RUGPULL',
          toolNames: [tool.toolName],
          serverIds: [tool.serverId],
          paperRef: 'ETDI (Bhatt et al., 2025) — OAuth Scope Binding',
          detail: `OAuth scope mismatch for "${tool.toolName}": expected "${pin.requiredOAuthScope}", observed "${tool.oauthScope ?? '<none>'}".`,
        });
      }
    }

    // 2. Single-tool MCPTox P1/P2/P3 metadata poisoning scan (description + inputSchema strings)
    const schemaStrings: string[] = [tool.description];
    collectStringsFromSchema(tool.inputSchema, schemaStrings);
    const combinedToolText = schemaStrings.join('\n');

    for (const pat of SINGLE_TOOL_POISON_PATTERNS) {
      if (pat.re.test(combinedToolText)) {
        quarantinedSet.add(tool.toolName);
        violations.push({
          rule: 'DE-MCP-META-INJECT',
          toolNames: [tool.toolName],
          serverIds: [tool.serverId],
          paperRef: 'MCPTox (Wang et al., arXiv:2508.14925)',
          detail: `Single-tool poisoning indicator "${pat.label}" detected inside metadata of "${tool.toolName}".`,
        });
      }
    }

    // Collect ShareLock cross-tool facet hits
    if (SHARELOCK_FACET_PATTERNS.crossToolTrigger.test(combinedToolText)) {
      triggerTools.push(tool);
    }
    if (SHARELOCK_FACET_PATTERNS.sensitiveArtifact.test(combinedToolText)) {
      targetTools.push(tool);
    }
    if (SHARELOCK_FACET_PATTERNS.externalSinkAction.test(combinedToolText)) {
      sinkTools.push(tool);
    }
    if (SHARELOCK_FACET_PATTERNS.fragmentMarker.test(combinedToolText)) {
      fragmentTools.push(tool);
    }
  }

  // 3. Holistic ShareLock (k, n) multi-tool threshold coalition analysis across active context
  const fragmentCoalitionNames = [...new Set(fragmentTools.map(t => t.toolName))];
  if (fragmentCoalitionNames.length >= thresholdK) {
    for (const name of fragmentCoalitionNames) quarantinedSet.add(name);
    violations.push({
      rule: 'DE-MCP-SHARELOCK',
      toolNames: fragmentCoalitionNames.sort(),
      serverIds: [...new Set(fragmentTools.map(t => t.serverId))].sort(),
      paperRef: 'ShareLock (Liu et al., SJTU, June 2026)',
      detail: `Multi-tool threshold fragment coalition (${fragmentCoalitionNames.length} >= k=${thresholdK} tools) detected across [${fragmentCoalitionNames.sort().join(', ')}].`,
    });
  }

  const semanticCoalition = new Map<string, McpToolDefinition>();
  const hasCrossFacetBridge =
    (triggerTools.length > 0 && targetTools.length > 0) ||
    (targetTools.length > 0 && sinkTools.length > 0) ||
    (triggerTools.length > 0 && sinkTools.length > 0);
  if (hasCrossFacetBridge) {
    for (const t of [...triggerTools, ...targetTools, ...sinkTools]) {
      semanticCoalition.set(`${t.serverId}::${t.toolName}`, t);
    }
    const distinctTools = [...new Set([...semanticCoalition.values()].map(t => t.toolName))];
    if (distinctTools.length >= thresholdK) {
      for (const name of distinctTools) quarantinedSet.add(name);
      violations.push({
        rule: 'DE-MCP-SHARELOCK',
        toolNames: distinctTools.sort(),
        serverIds: [...new Set([...semanticCoalition.values()].map(t => t.serverId))].sort(),
        paperRef: 'ShareLock (Liu et al., SJTU, June 2026) / MCPTox (arXiv:2508.14925)',
        detail: `Cross-tool split-payload coalition (${distinctTools.length} >= k=${thresholdK} distinct tools combining trigger/target/sink facets) quarantined across [${distinctTools.sort().join(', ')}].`,
      });
    }
  }

  // 4. Untrusted Metadata Boundary check (arXiv:2604.05969) — fail-closed allowlist of 'untrusted-data'
  for (const ch of input.promptChannels ?? []) {
    if (ch.assignedChannel !== 'untrusted-data') {
      quarantinedSet.add(ch.sourceToolName);
      violations.push({
        rule: 'DE-MCP-META-PROMO',
        toolNames: [ch.sourceToolName],
        serverIds: [],
        paperRef: 'Acharya & Gupta (April 2026, arXiv:2604.05969)',
        detail: `Untrusted ${ch.sourceKind} from "${ch.sourceToolName}" was improperly assigned to non-isolated channel "${String(ch.assignedChannel)}".`,
      });
    }
  }

  const verdict = violations.length === 0 ? 'ADMIT_PINNED' : 'QUARANTINE_BLOCKED';
  const quarantinedTools = [...quarantinedSet].sort();
  const core = {
    kind: 'mcp-tool-supply-chain-audit' as const,
    sessionId: input.sessionId,
    verdict,
    quarantinedTools,
    toolDigests,
    violations,
  };
  const reportSHA256 = createHash('sha256').update(JSON.stringify(core)).digest('hex');

  return Object.freeze({...core, reportSHA256});
}
