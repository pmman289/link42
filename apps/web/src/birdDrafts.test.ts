import { describe, expect, it } from "vitest";
import { acknowledgeSave, changedFiles, confirmedVersions, isBirdResource } from "./birdDrafts";
import type { BirdFileDraft } from "./types";

const key = "/etc/bird/bird.conf";
const draft: BirdFileDraft = {
  resource: {
    name: "bird.conf", path: key, resource_key: key, size: 2, mtime: "2026-11-11",
    is_main: true, editable: true, sha256: "v1",
  },
  sha256: "v1", content: "提交内容\n", originalContent: "旧内容\n",
};

describe("BIRD 草稿", () => {
  const sent = changedFiles({ [key]: draft });
  const versions = confirmedVersions(sent, [{ resource_key: key, sha256: "v2" }]);

  it("保留等待保存时输入的文本并使用新版本继续编辑", () => {
    const current = { [key]: { ...draft, content: "继续编辑\n" } };
    const updated = acknowledgeSave(current, sent, versions);
    expect(updated[key].originalContent).toBe("提交内容\n");
    expect(changedFiles(updated)).toEqual([{ resource_key: key, base_sha256: "v2", content: "继续编辑\n" }]);
    expect(current[key].sha256).toBe("v1");
  });

  it("确认的内容和当前文本相同时清除修改标记", () => {
    const updated = acknowledgeSave({ [key]: draft }, sent, versions);
    expect(changedFiles(updated)).toEqual([]);
    expect(updated[key].resource.sha256).toBe("v2");
  });

  it("不会复活已关闭的文件或覆盖更新的草稿版本", () => {
    expect(acknowledgeSave({}, sent, versions)).toEqual({});
    const newer = { [key]: { ...draft, sha256: "v3" } };
    expect(acknowledgeSave(newer, sent, versions)).toEqual(newer);
  });

  it("不完整的回执保留未确认的修改", () => {
    const partial = confirmedVersions(sent, [
      null, { resource_key: key }, { resource_key: "/other", sha256: "v2" }, { resource_key: key, sha256: "" },
    ]);
    expect(partial.size).toBe(0);
    expect(changedFiles(acknowledgeSave({ [key]: draft }, sent, partial))).toEqual(sent);
  });

  it("拒绝缺少文件路径、版本号或编辑权限的响应", () => {
    expect(isBirdResource(draft.resource)).toBe(true);
    expect(isBirdResource({ ...draft.resource, sha256: "" })).toBe(false);
    expect(isBirdResource({ ...draft.resource, path: null })).toBe(false);
    expect(isBirdResource({ ...draft.resource, editable: undefined })).toBe(false);
  });
});
