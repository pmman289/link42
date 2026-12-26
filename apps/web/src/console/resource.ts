import { api, apiWithRevision } from "../api";
import { formatUserError } from "../errors";
import { StaleRequestError } from "../requestGeneration";

type Snapshot<T> = {
  data?: T;
  updatedAt?: Date;
  error: string;
  loading: boolean;
};

/** 只缓存一次视图内的单个 GET。离开该资源会释放请求，写入成功可直接接受返回实体。 */
export class Resource<T> {
  private state: Snapshot<T>;
  private listeners = new Set<() => void>();
  private request?: { controller: AbortController; done: Promise<void> };

  constructor(
    readonly path: string | null,
    private merge?: (current: T, incoming: T) => T,
    private revision?: string | null,
  ) {
    this.state = { error: "", loading: !!path };
  }

  snapshot = () => this.state;

  subscribe = (listener: () => void) => {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  };

  private update(state: Snapshot<T>) {
    this.state = state;
    this.listeners.forEach((listener) => listener());
  }

  cancel = () => {
    this.request?.controller.abort();
    this.request = undefined;
  };

  /** 服务端返回的完整版本替代此前发起的读取。 */
  accept = (data: T) => {
    this.cancel();
    this.update({ data, updatedAt: new Date(), error: "", loading: false });
  };

  /** 写入只更新一个条目，保留上次全量刷新时间和故障提示。 */
  patch = (change: (current: T) => T) => {
    if (this.state.data === undefined) return;
    this.cancel();
    this.update({ ...this.state, data: change(this.state.data), loading: false });
  };

  /** 周期读取共享在途请求，主动刷新或写入后的重读可取代旧请求。 */
  refresh = (replace = false): Promise<void> => {
    if (!this.path) return Promise.resolve();
    if (this.request && !replace) return this.request.done;
    this.cancel();
    const controller = new AbortController();
    const done = this.read(this.path, controller.signal);
    this.request = { controller, done };
    if (this.state.data === undefined) this.update({ ...this.state, loading: true });
    return done;
  };

  private async read(path: string, signal: AbortSignal) {
    try {
      const response = this.revision ? await apiWithRevision<T>(path, { signal }) : null;
      if (response && response.revision !== this.revision) {
        throw new Error("接口已发生变化，请刷新列表后重新选择。");
      }
      const incoming = response ? response.data : await api<T>(path, { signal });
      if (signal.aborted) return;
      const { data } = this.state;
      this.update({
        data: this.merge && data !== undefined ? this.merge(data, incoming) : incoming,
        updatedAt: new Date(), error: "", loading: false,
      });
    } catch (error) {
      if (!signal.aborted && !(error instanceof StaleRequestError)) {
        this.update({ ...this.state, error: formatUserError(error), loading: false });
      }
    } finally {
      if (!signal.aborted) this.request = undefined;
    }
  }
}
