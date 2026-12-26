import { useEffect, useRef } from "react";
import { useMotion } from "./Motion";
import { atmosphere, paintNetwork } from "./artwork/globe";

export default function NetworkGlobe() {
  const backdrop = useRef<HTMLCanvasElement>(null);
  const foreground = useRef<HTMLCanvasElement>(null);
  const view = useRef({ x: 0, y: 0, time: 0 });
  const { running } = useMotion();

  useEffect(() => {
    const canvas = foreground.current;
    const sky = backdrop.current?.getContext("2d");
    const network = canvas?.getContext("2d");
    if (!canvas || !network || !sky) return;

    const state = view.current;
    let radius = 0;
    let width = 0;
    let height = 0;
    let frame = 0;
    let visible = false;
    let previous = 0;
    let x = 0;
    let y = 0;

    const draw = () => {
      network.clearRect(-width / 2, -height / 2, width, height);
      paintNetwork(network, radius, state.time, state.x, state.y);
    };

    function render(now: number) {
      const elapsed = now - previous;
      if (!previous || elapsed >= 1000 / 30 - 1) {
        const step = previous ? Math.min(.08, elapsed / 1000) : 0;
        previous = now;
        state.time += step;
        const follow = 1 - Math.exp(-step * 4);
        state.x += (x - state.x) * follow;
        state.y += (y - state.y) * follow;
        draw();
      }
      frame = requestAnimationFrame(render);
    }

    const resize = new ResizeObserver(([entry]) => {
      ({ width, height } = entry.contentRect);
      if (!width || !height) return;
      const scale = Math.min(window.devicePixelRatio || 1, 2, 1600 / Math.max(width, height));
      radius = Math.min(width * .345, height * .318);
      for (const layer of [sky, network]) {
        layer.canvas.width = Math.round(width * scale);
        layer.canvas.height = Math.round(height * scale);
        layer.setTransform(scale, 0, 0, scale, layer.canvas.width / 2, layer.canvas.height / 2);
      }
      atmosphere(sky, radius);
      draw();
    });
    resize.observe(canvas);

    const intersection = new IntersectionObserver(([entry]) => {
      if (visible === entry.isIntersecting) return;
      visible = entry.isIntersecting;
      if (visible && running) {
        previous = 0;
        frame = requestAnimationFrame(render);
      } else cancelAnimationFrame(frame);
    });
    intersection.observe(canvas);
    const aim = (event: PointerEvent) => {
      if (event.pointerType !== "mouse" || !running) return;
      const box = canvas.getBoundingClientRect();
      x = (event.clientX - box.left) / box.width * 2 - 1;
      y = (event.clientY - box.top) / box.height * 2 - 1;
    };
    function reset() { x = y = 0; }
    canvas.addEventListener("pointermove", aim);
    canvas.addEventListener("pointerleave", reset);
    return () => {
      cancelAnimationFrame(frame);
      resize.disconnect();
      intersection.disconnect();
      canvas.removeEventListener("pointermove", aim);
      canvas.removeEventListener("pointerleave", reset);
    };
  }, [running]);

  return <div className="networkGlobe" aria-hidden="true">
    <canvas ref={backdrop} />
    <canvas ref={foreground} />
  </div>;
}
