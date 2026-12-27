import { useMemo } from "react";
import { parseUnifiedDiff } from "../utils/diff";

interface DiffViewerProps {
  text: string;
  wrap?: boolean;
}

export function DiffViewer({ text, wrap = true }: DiffViewerProps) {
  const parsed = useMemo(() => parseUnifiedDiff(text), [text]);

  return (
    <div
      className="rounded-lg border overflow-hidden"
      style={{ borderColor: "var(--border)", backgroundColor: "var(--code-bg)" }}
    >
      <div
        className="px-3 py-1.5 border-b flex flex-wrap items-center justify-between gap-2 text-[11px]"
        style={{ borderColor: "var(--border)", backgroundColor: "var(--surface-2)" }}
      >
        <div className="min-w-0 flex flex-wrap items-center gap-2">
          <span className="font-semibold mono truncate">
            {parsed.files.length > 0 ? parsed.files.join(", ") : "Patch diff"}
          </span>
        </div>
        <div className="flex items-center gap-2 mono font-semibold tabular-nums shrink-0">
          <span className="text-success">+{parsed.additions}</span>
          <span className="text-danger">−{parsed.deletions}</span>
        </div>
      </div>

      <div className="overflow-auto scroller max-h-80 mono text-[11.5px] leading-relaxed">
        <table className="w-full border-collapse">
          <tbody>
            {parsed.rows.map((row, idx) => {
              if (row.kind === "file") {
                return (
                  <tr
                    key={idx}
                    style={{
                      backgroundColor: "color-mix(in oklab, var(--surface-2) 65%, transparent)",
                      color: "var(--muted)",
                    }}
                  >
                    <td colSpan={4} className="px-3 py-1 font-semibold whitespace-pre">
                      {row.text}
                    </td>
                  </tr>
                );
              }
              if (row.kind === "hunk") {
                return (
                  <tr
                    key={idx}
                    style={{
                      backgroundColor: "color-mix(in oklab, var(--accent) 9%, transparent)",
                      color: "var(--info)",
                    }}
                  >
                    <td colSpan={4} className="px-3 py-0.5 whitespace-pre font-medium">
                      {row.text}
                    </td>
                  </tr>
                );
              }
              const bg =
                row.kind === "add"
                  ? "color-mix(in oklab, var(--success) 11%, transparent)"
                  : row.kind === "del"
                    ? "color-mix(in oklab, var(--danger) 11%, transparent)"
                    : "transparent";
              const sign = row.kind === "add" ? "+" : row.kind === "del" ? "−" : " ";
              const signColor =
                row.kind === "add"
                  ? "var(--success)"
                  : row.kind === "del"
                    ? "var(--danger)"
                    : "var(--subtle)";
              return (
                <tr key={idx} style={{ backgroundColor: bg }}>
                  <td
                    className="select-none text-right align-top pl-2 pr-1.5 py-0 tabular-nums w-9 border-r"
                    style={{ color: "var(--muted)", borderColor: "var(--border)" }}
                  >
                    {row.oldLine ?? ""}
                  </td>
                  <td
                    className="select-none text-right align-top pl-1.5 pr-2 py-0 tabular-nums w-9 border-r"
                    style={{ color: "var(--muted)", borderColor: "var(--border)" }}
                  >
                    {row.newLine ?? ""}
                  </td>
                  <td
                    className="select-none text-center align-top w-5 py-0 font-semibold"
                    style={{ color: signColor }}
                  >
                    {sign}
                  </td>
                  <td
                    className={`pr-3 py-0 ${wrap ? "whitespace-pre-wrap break-words" : "whitespace-pre"}`}
                    style={{ color: "var(--text)" }}
                  >
                    {row.text || " "}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
