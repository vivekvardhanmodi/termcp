import type { McpTermConfig, SecurityMode } from "../types";

export interface DraftPathResolution {
  effective_mode: SecurityMode;
  matched_rule_root: string | null;
  source: "mode_rule" | "default_mode";
}

function normalizePosixSegments(raw: string): { isTilde: boolean; segments: string[] } | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed === "~") {
    return { isTilde: true, segments: [] };
  }
  if (trimmed.startsWith("~/")) {
    const rest = trimmed.slice(2).split("/").filter((s) => s !== "" && s !== ".");
    const out: string[] = [];
    for (const seg of rest) {
      if (seg === "..") {
        if (out.length === 0) return null;
        out.pop();
      } else {
        out.push(seg);
      }
    }
    return { isTilde: true, segments: out };
  }
  if (!trimmed.startsWith("/")) return null;
  const parts = trimmed.split("/").filter((s) => s !== "" && s !== ".");
  const out: string[] = [];
  for (const seg of parts) {
    if (seg === "..") {
      out.pop();
    } else {
      out.push(seg);
    }
  }
  return { isTilde: false, segments: out };
}

function formatNormalizedRoot(parsed: { isTilde: boolean; segments: string[] }): string {
  if (parsed.isTilde) {
    return parsed.segments.length === 0 ? "~" : `~/${parsed.segments.join("/")}`;
  }
  return `/${parsed.segments.join("/")}`;
}

export function resolveDraftModeRule(
  rawPath: string,
  config: Pick<McpTermConfig, "mode" | "mode_rules" | "sandbox">,
): DraftPathResolution | null {
  const trimmed = rawPath.trim();
  if (!trimmed) return null;

  if (
    (trimmed === "/workspace" || trimmed.startsWith("/workspace/")) &&
    config.mode === "sandbox"
  ) {
    return {
      effective_mode: "sandbox",
      matched_rule_root: config.sandbox.workspace_dir,
      source: "default_mode",
    };
  }

  const target = normalizePosixSegments(trimmed);
  if (!target || config.mode_rules.length === 0) {
    return {
      effective_mode: config.mode,
      matched_rule_root: null,
      source: "default_mode",
    };
  }

  let bestMode: SecurityMode | null = null;
  let bestRootStr: string | null = null;
  let bestSegments = -1;
  let bestChars = -1;

  for (const rule of config.mode_rules) {
    const cleaned = rule.path.trim();
    if (!cleaned || !(cleaned.startsWith("/") || cleaned === "~" || cleaned.startsWith("~/"))) {
      continue;
    }
    const root = normalizePosixSegments(cleaned);
    if (!root || root.isTilde !== target.isTilde) continue;
    if (target.segments.length < root.segments.length) continue;

    let matches = true;
    for (let i = 0; i < root.segments.length; i++) {
      if (target.segments[i] !== root.segments[i]) {
        matches = false;
        break;
      }
    }
    if (!matches) continue;

    const rootStr = formatNormalizedRoot(root);
    const segmentScore = root.segments.length + 1;
    const charScore = rootStr.length;
    if (
      segmentScore > bestSegments ||
      (segmentScore === bestSegments && charScore > bestChars)
    ) {
      bestSegments = segmentScore;
      bestChars = charScore;
      bestMode = rule.mode;
      bestRootStr = rootStr;
    }
  }

  if (bestMode === null || bestRootStr === null) {
    return {
      effective_mode: config.mode,
      matched_rule_root: null,
      source: "default_mode",
    };
  }

  return {
    effective_mode: bestMode,
    matched_rule_root: bestRootStr,
    source: "mode_rule",
  };
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kib = bytes / 1024;
  if (kib < 1024) {
    return `${Number.isInteger(kib) ? kib : kib.toFixed(1)} KiB`;
  }
  const mib = kib / 1024;
  return `${Number.isInteger(mib) ? mib : mib.toFixed(1)} MiB`;
}
