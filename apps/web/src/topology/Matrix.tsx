import { useRef, useState, type KeyboardEvent } from "react";
import { ArrowLeftRight, Crosshair } from "lucide-react";
import { TopologyLegend } from "../NetworkOverview";
import { pairCaption, toneText } from "./graph";
import { Status } from "./Controls";
import type { Explorer } from "./useExplorer";

const pageSize = 32;
const number = (index: number) => String(index + 1).padStart(2, "0");

function Range({ label, count, start, change }: {
  label: string; count: number; start: number; change: (start: number) => void;
}) {
  return <select aria-label={label} className="topologyPicker" value={start}
    onChange={(ev) => change(+ev.currentTarget.value)}>
    {Array.from({ length: Math.ceil(count / pageSize) }, (_, i) => <option key={i} value={i * pageSize}>
      {label} {i * pageSize + 1}–{Math.min(count, (i + 1) * pageSize)}
    </option>)}
  </select>;
}

/** 两轴单独翻页，任意两个节点都能比较，上百节点时也不生成全量的 N² 个控件。 */
export function Matrix({ explorer }: { explorer: Explorer }) {
  const { graph, trace } = explorer;
  const { nodes, adjacent } = graph;
  const [row, setRow] = useState(0);
  const [column, setColumn] = useState(0);
  const [active, setActive] = useState<[number, number]>(() => [
    0, Math.max(0, nodes.slice(0, pageSize).findIndex((node) => adjacent.get(nodes[0].id)?.has(node.id))),
  ]);
  const table = useRef<HTMLTableElement>(null);
  const top = row < nodes.length ? row : 0;
  const left = column < nodes.length ? column : 0;
  const rows = nodes.slice(top, top + pageSize);
  const columns = nodes.slice(left, left + pageSize);
  const y = Math.min(active[0], rows.length - 1), x = Math.min(active[1], columns.length - 1);
  const a = rows[y], b = columns[x];
  const chosen = adjacent.get(a.id)!.get(b.id);
  function axis(horizontal: boolean) {
    const index = horizontal ? left + x : top + y;
    return <select aria-label={horizontal ? "矩阵列节点" : "矩阵行节点"} value={index}
      title={nodes[index].name} className="topologyPicker" onChange={(event) => {
        const next = Number(event.currentTarget.value);
        const page = next - next % pageSize;
        const target: [number, number] = horizontal ? [y, next - page] : [next - page, x];
        if (horizontal) setColumn(page);
        else setRow(page);
        setActive(target);
        requestAnimationFrame(() => {
          table.current?.querySelector(`[data-cell="${target.join("-")}"]`)
            ?.scrollIntoView({ block: "nearest", inline: "nearest" });
        });
      }}>
      {nodes.map((node, i) => <option key={node.id} value={i}>{number(i)} · {node.name}</option>)}
    </select>;
  }
  function move(event: KeyboardEvent<HTMLButtonElement>) {
    const step: Record<string, [number, number]> = {
      ArrowUp: [-1, 0], ArrowDown: [1, 0], ArrowLeft: [0, -1], ArrowRight: [0, 1],
    };
    if (!(event.key in step)) return;
    event.preventDefault();
    const [dy, dx] = step[event.key];
    const [fromY, fromX] = event.currentTarget.dataset.cell!.split("-").map(Number);
    const dest = `[data-cell="${fromY + dy}-${fromX + dx}"]`;
    event.currentTarget.closest("table")?.querySelector<HTMLButtonElement>(dest)?.focus();
  }
  return <>
    <div className="topologyBar matrixBar">
      <div className="matrixAxes">{axis(false)}<ArrowLeftRight size={14} />{axis(true)}</div>
      <span className="matrixSelection" role="status">
        <span className="srOnly">{a.name} ↔ {b.name}</span>
        {chosen ? <Status tone={chosen.tone} label={toneText[chosen.tone] + " · " + pairCaption(chosen)} />
          : a.id === b.id ? "同一节点" : "无直连链路"}
      </span>
      <button type="button" className="mapAction" disabled={!chosen} onClick={() => chosen && trace(chosen)}>
        <Crosshair size={14} />定位
      </button>
      {nodes.length > pageSize && <div className="topologyActions">
        <Range label="行" count={nodes.length} start={top} change={setRow} />
        <Range label="列" count={nodes.length} start={left} change={setColumn} />
      </div>}
    </div>
    <div className="topologyScroll matrixScroll">
      <table ref={table} className="pairMatrix" aria-label="直连关系矩阵，使用方向键选择，按 Enter 定位链路">
        <thead><tr><th scope="col">节点</th>{columns.map((node, i) => (
          <th scope="col" key={node.id} title={node.name} data-mark={i === x}>
            {number(left + i)}<span className="srOnly">{node.name}</span>
          </th>
        ))}</tr></thead>
        <tbody>
          {rows.map((source, i) => <tr key={source.id} data-mark={y === i}>
            <th scope="row"><button type="button" title={source.name} onClick={() => explorer.direct(source.id)}>
              <small>{number(top + i)}</small><span>{source.name}</span>
            </button></th>
            {columns.map((target, j) => {
              const pair = adjacent.get(source.id)!.get(target.id);
              const self = source.id === target.id;
              const count = pair && pair.link_count > 1 ? "×" + pair.link_count + " " : "";
              const title = `${count}${source.name} ↔ ${target.name} · ${pair ? pair.description : self ? "同一节点" : "无直连链路"}`;
              return <td key={target.id} data-mark={x === j}>
                <button type="button" className={`matrixCell ${pair?.tone ?? "none"}`} aria-label={title} title={title}
                  aria-disabled={!pair} tabIndex={y === i && x === j ? 0 : -1} data-selected={y === i && x === j}
                  data-cell={i + "-" + j} onKeyDown={move}
                  onPointerEnter={(e) => { if (e.pointerType !== "touch") setActive([i, j]); }}
                  onFocus={() => setActive([i, j])} onClick={() => { setActive([i, j]); if (pair) trace(pair); }}>
                  {pair ? pair.link_count > 1 ? "×" + pair.link_count : <i /> : self ? "—" : ""}
                </button>
              </td>;
            })}
          </tr>)}
        </tbody>
      </table>
    </div>
    <div className="topologyFoot"><TopologyLegend /><span>空白表示无直连 · ×N 表示多条链路</span></div>
  </>;
}
