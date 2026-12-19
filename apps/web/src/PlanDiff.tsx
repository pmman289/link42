import { useEffect, useRef } from "react";

function lineType(line: string) {
  if (line.startsWith("+++ ") || line.startsWith("--- ") || line.startsWith("@@")) return "meta";
  if (line.startsWith("+")) return "added";
  if (line.startsWith("-")) return "removed";
  return "context";
}

export default function PlanDiff({ diff }: { diff: string }) {
  const preview = useRef<HTMLDivElement>(null);
  useEffect(() => {
    preview.current?.closest(".plan")?.scrollIntoView({ block: "start" });
  }, [diff]);
  const lines = diff.trim() ? diff.split("\n") : [];
  return (
    <div className="planPreview" ref={preview}>
      {lines.length ? (
        <pre aria-label="部署差异" tabIndex={0}>
          {lines.map((line, index) => (
            <span className={lineType(line)} key={index}>{line}{index + 1 < lines.length ? "\n" : ""}</span>
          ))}
        </pre>
      ) : <p className="formNotice">本次没有需要下发的配置变化。</p>}
    </div>
  );
}
