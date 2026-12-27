import { useId } from "react";
import server from "./server.svg";

/** 首次接入示意图，和拓扑卡片使用同一套节点图形。 */
export function ConnectionScene() {
  const id = useId();
  return (
    <svg className="connectionScene" viewBox="0 0 480 276" aria-hidden="true" fill="none">
      <defs>
        <pattern id={id} width="24" height="14" patternUnits="userSpaceOnUse">
          <circle cx="12" cy="7" r="1.2" fill="currentColor" opacity=".34" />
        </pattern>
        <g id={id + "station"}>
          <path d="M-72 0v8q0 4 7 8l54 28a25 25 0 0 0 22 0l54-28q7-4 7-8v-8" fill="var(--accent-line)" />
          <path d="m-65-8 54-28a25 25 0 0 1 22 0L65-8q14 8 0 16L11 36a25 25 0 0 1-22 0L-65 8q-14-8 0-16Z"
            fill="var(--surface)" stroke="var(--accent-line)" strokeWidth="1.5" />
          <image href={server} x="-56" y="-87" width="112" height="112" />
        </g>
      </defs>
      <ellipse cx="240" cy="141" rx="238" ry="120" fill={`url(#${id})`} />
      <g stroke="currentColor" opacity=".24">
        <ellipse cx="240" cy="141" rx="206" ry="102" strokeDasharray="4 5" />
        <path d="M33 142 218 49q22-11 44 0l185 93M33 149l185 93q22 11 44 0l185-93" />
      </g>
      {[1, -1].map((side) => (
        <g key={side} transform={`translate(240 0) scale(${side} 1)`}>
          <path d="M157 163 36 104" stroke="var(--accent-line)" strokeWidth="3" />
          <path className="setupSignal" d="M157 163 36 104" stroke="currentColor" strokeWidth="4" strokeLinecap="round" pathLength="100" />
          <use href={`#${id}station`} transform={`translate(157 163) scale(${side * .63} .63)`} />
          <circle cx="125" cy="62" r="5" fill="#81adff" />
          <circle cx="96" cy="222" r="3.5" fill="currentColor" />
        </g>
      ))}
      <use className="setupHub" href={`#${id}station`} transform="translate(240 124) scale(1.22)" />
      <g transform="translate(298 136)">
        <circle r="21" fill="var(--surface)" />
        <circle r="17" fill="#09b88e" />
        <path d="M-7 0h14M0-7V7" stroke="#fff" strokeWidth="3" strokeLinecap="round" />
      </g>
    </svg>
  );
}
