/** 相同 ID 的请求按提交顺序串行写入，尚未发出的修改只保留最后一次。 */
export class LatestWrites<Key = number> {
  private readonly pending = new Map<Key, Promise<void>>();

  has(id: Key) {
    return this.pending.has(id);
  }

  save(id: Key, write: () => Promise<void>): Promise<void> {
    const previous = this.pending.get(id) ?? Promise.resolve();
    const request: Promise<void> = previous.catch(() => undefined).then(async () => {
      if (this.pending.get(id) !== request) return;
      try {
        await write();
      } catch (error) {
        if (this.pending.get(id) === request) throw error;
      } finally {
        if (this.pending.get(id) === request) this.pending.delete(id);
      }
    });
    this.pending.set(id, request);
    return request;
  }

  /** 重置或重新读取时等待正在进行和排队的写入。 */
  async flush() {
    while (this.pending.size) await Promise.allSettled([...this.pending.values()]);
  }

  clear() {
    this.pending.clear();
  }
}
