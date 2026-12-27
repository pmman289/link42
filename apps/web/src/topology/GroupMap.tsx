import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { ChevronRight } from "lucide-react";
import { Status } from "./Controls";
import { through } from "./arrange";
import { groupNetwork, type Cluster, type Grouped } from "./groups";
import { fitRegionGroups } from "./regionLayout";
import type { Explorer } from "./useExplorer";

// 常见的两到六组优先直接画出组间关系。更多分组时改用列表，避免再次形成密集连线。
export function GroupMap({ data, chosen, select }: {
  data: Grouped; chosen?: string; select: (group: Cluster) => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  useLayoutEffect(() => {
    const element = ref.current!;
    const resize = () => setWidth(element.clientWidth);
    resize();
    const observer = new ResizeObserver(resize);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  const { groups } = data;
  const { list, positions, paths, w, h } = useMemo(() => groupDiagram(data, width), [data, width]);
  return <div ref={ref} className={`clusterMap${list ? " clusterList" : ""}`} style={list ? undefined : { height: h }}>
    {!list && !!width && <>
      <svg aria-hidden="true" width={width} height={h}>
        {paths.map(({ line, a, b }, i) => <g key={i} className={`topologyEdge ${line.tone}`}>
          <path className="react-flow__edge-path" d={`M${a.x} ${a.y} L${b.x} ${b.y}`} />
        </g>)}
      </svg>
      {paths.map(({ line, x, y }, i) => <span key={i} className={`clusterCount ${line.tone}`}
        style={{ left: x, top: y }} title={`${line.from.name} ↔ ${line.to.name}，${line.count} 条链路，${line.alarms} 条异常`}>
        {line.count} 条
      </span>)}
    </>}
    {groups.map((group, i) => {
      const { inside, outside } = group;
      const count = inside.alarms + outside.alarms;
      return <button className="clusterNode" key={group.key} type="button" aria-pressed={group.key === chosen}
        style={list ? undefined : { left: positions[i].x, top: positions[i].y, width: w }}
        onClick={() => select(group)}>
        <strong title={group.name}>{group.name}</strong>
        <span>{group.members.length} 节点 · {inside.count} 条组内</span>
        {count ? <Status tone={inside.tone === "critical" || outside.tone === "critical" ? "critical" : "warning"}
          label={count + " 条相关异常"} /> : <span>{outside.count} 条跨组<ChevronRight size={13} /></span>}
      </button>;
    })}
  </div>;
}

function groupDiagram(data: Grouped, width: number) {
  const { groups, crossings } = data;
  const n = groups.length;
  const crowded = n > 6 || (width < 850 && n > 4) || crossings.length > n + 1;
  let h = n < 3 ? 158 : 268;
  let w = Math.min(198, width * (n === 1 ? .86 : n > 4 ? .25 : .372));
  const rows = n <= 2 ? [n] : [Math.ceil(n / 2), Math.floor(n / 2)];
  let positions = groups.map((_, i) => {
    const row = Number(i >= rows[0]);
    const columns = rows[row];
    const index = row ? i - rows[0] : i;
    return {
      x: columns === 1 ? width / 2 : width * (.212 + index * .576 / (columns - 1)),
      y: n < 3 ? h / 2 : row ? h - 65 : 65,
    };
  });
  const regional = !crowded && data.by === "region" && fitRegionGroups(data, width, positions, w, h);
  // 将连接最多的两组放到相邻位置，尽量保留一条清楚的对角线。
  if (regional) {
    ({ positions, w, h } = regional);
  } else if (n === 4) {
    const match = (a: number, b: number) => Number(crossings.some(({ from, to }) =>
      (groups[a] === from && groups[b] === to) || (groups[b] === from && groups[a] === to)));
    const pairs = [[3, 1, 2], [1, 2, 3], [2, 1, 3]];
    const score = ([a, b, c]: number[]) => match(0, a) + match(b, c);
    const [opposite] = pairs.sort((a, b) => score(a) - score(b))[0];
    [positions[opposite], positions[3]] = [positions[3], positions[opposite]];
  }
  const paths = crowded ? [] : crossings.map((line) => {
    const a = positions[groups.indexOf(line.from)], b = positions[groups.indexOf(line.to)];
    const diagonal = a.y !== b.y && a.x !== b.x;
    const ratio = diagonal && crossings.length > n && !regional ? .36 : .5;
    return { line, a, b, x: a.x + (b.x - a.x) * ratio, y: a.y + (b.y - a.y) * ratio };
  });
  const list = crowded || paths.some(({ a, b, x, y }, i) =>
    positions.some((p) => p !== a && p !== b && through(a, b, p, w / 2, 44)) ||
    paths.slice(0, i).some((p) => Math.abs(p.x - x) < 44 && Math.abs(p.y - y) < 25));
  return { list, positions, paths, w, h };
}

export function ZoomGroups({ explorer }: { explorer: Explorer }) {
  const { graph, groupBy, labels } = explorer;
  const data = useMemo(() => groupNetwork(graph, groupBy, labels), [graph, groupBy, labels]);
  return <div className="zoomGroups">
    <GroupMap data={data} select={(group) => explorer.group(group.key)} />
  </div>;
}
