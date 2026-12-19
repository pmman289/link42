/** 仅为可见页面安排周期刷新。切回时立即读一次，不补发后台错过的轮次。 */
export function pollWhileVisible(refresh: () => void, interval: number, immediate = false) {
  let timer: ReturnType<typeof setInterval> | undefined;

  function stop() {
    if (timer === undefined) return;
    clearInterval(timer);
    timer = undefined;
  }

  function start(refreshNow: boolean) {
    if (timer !== undefined || document.hidden) return;
    timer = setInterval(refresh, interval);
    if (refreshNow) refresh();
  }

  function visibilityChanged() {
    if (document.hidden) stop();
    else start(true);
  }

  document.addEventListener("visibilitychange", visibilityChanged);
  start(immediate);
  return () => {
    document.removeEventListener("visibilitychange", visibilityChanged);
    stop();
  };
}
