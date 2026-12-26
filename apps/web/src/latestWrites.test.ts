import { expect, it, vi } from "vitest";
import { LatestWrites } from "./latestWrites";

function gate() {
  let open!: () => void;
  const wait = new Promise<void>((resolve) => { open = resolve; });
  return { wait, open };
}

it("同一节点只并发一个请求，按最终位置落库，不阻塞其他节点", async () => {
  const queue = new LatestWrites();
  const started = gate();
  const finish = gate();
  const events: string[] = [];
  const first = queue.save(1, async () => {
    events.push("开始");
    started.open();
    await finish.wait;
    events.push("结束");
  });
  await started.wait;
  const skipped = vi.fn();
  const second = queue.save(1, skipped);
  const third = queue.save(1, async () => { events.push("最终位置"); });
  await queue.save(2, async () => { events.push("其他节点"); });
  const reset = queue.flush().then(() => events.push("重置"));
  expect(events).toEqual(["开始", "其他节点"]);
  finish.open();
  await Promise.all([first, second, third, reset]);
  expect(skipped).not.toHaveBeenCalled();
  expect(events).toEqual(["开始", "其他节点", "结束", "最终位置", "重置"]);
});

it("写入失败不阻止后续拖动，退出登录时丢弃等待中的操作", async () => {
  const queue = new LatestWrites();
  await expect(queue.save(3, async () => { throw new Error("保存失败"); })).rejects.toThrow("保存失败");
  const save = vi.fn();
  await queue.save(3, save);
  const old = queue.save(3, save);
  queue.clear();
  await old;
  expect(save).toHaveBeenCalledTimes(1);
});

it("失焦当场上锁，同一用途的排队写入和其他端口全部结束后才允许离开", async () => {
  const queue = new LatestWrites<string>();
  const started = gate();
  const finish = gate();
  const sizes: number[] = [];
  const unsubscribe = queue.subscribe(() => sizes.push(queue.size()));
  const first = queue.save("purpose", async () => { started.open(); await finish.wait; });
  expect(queue.size()).toBe(1);
  expect(sizes).toEqual([1]);
  await started.wait;
  const last = queue.save("purpose", async () => { throw new Error("保存失败"); });
  await queue.save("range", async () => {});
  expect(sizes).toContain(2);
  expect(queue.size()).toBe(1);
  expect(sizes).not.toContain(0);
  finish.open();
  await first;
  await expect(last).rejects.toThrow("保存失败");
  expect(sizes.filter((size) => !size)).toHaveLength(1);
  expect(queue.size()).toBe(0);
  unsubscribe();
  const count = sizes.length;
  await queue.save("retry", async () => {});
  expect(sizes).toHaveLength(count);
});
