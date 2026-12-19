import type { BirdFileDraft, BirdResource } from "./types";

export type BirdDrafts = Record<string, BirdFileDraft>;
export type SubmittedFile = { resource_key: string; base_sha256: string; content: string };

export function isBirdResource(value: unknown): value is BirdResource {
  if (typeof value !== "object" || !value) return false;
  const resource = value as Partial<BirdResource>;
  return typeof resource.resource_key === "string" && resource.resource_key.startsWith("/")
    && typeof resource.path === "string" && typeof resource.name === "string"
    && typeof resource.sha256 === "string" && resource.sha256.length > 0
    && typeof resource.mtime === "string" && typeof resource.size === "number"
    && typeof resource.editable === "boolean" && typeof resource.is_main === "boolean";
}

export function changedFiles(drafts: BirdDrafts): SubmittedFile[] {
  return Object.values(drafts)
    .filter((draft) => draft.content !== draft.originalContent)
    .map((draft) => ({
      resource_key: draft.resource.resource_key,
      content: draft.content,
      base_sha256: draft.sha256,
    }));
}

/** 只有本次请求中的文件收到新版本号，才能推进对应草稿的保存基线。 */
export function confirmedVersions(sent: SubmittedFile[], result: unknown): Map<string, string> {
  const expected = new Set(sent.map((file) => file.resource_key));
  const versions = new Map<string, string>();
  if (!Array.isArray(result)) return versions;
  for (const saved of result) {
    if (!saved || typeof saved.resource_key !== "string" || !expected.has(saved.resource_key)) continue;
    if (typeof saved.sha256 === "string" && saved.sha256.trim()) versions.set(saved.resource_key, saved.sha256);
  }
  return versions;
}

export function acknowledgeSave(
  current: BirdDrafts,
  sent: SubmittedFile[],
  versions: ReadonlyMap<string, string>,
): BirdDrafts {
  const next = { ...current };
  for (const file of sent) {
    const key = file.resource_key;
    const draft = current[key];
    const sha256 = versions.get(key);
    if (!draft || !sha256 || draft.sha256 !== file.base_sha256) continue;
    // 等待节点执行期间仍允许输入。只标记发送时的内容，保留后续修改。
    next[key] = {
      ...draft,
      originalContent: file.content,
      sha256,
      resource: { ...draft.resource, sha256 },
    };
  }
  return next;
}
