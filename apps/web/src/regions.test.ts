import { describe, expect, it } from "vitest";
import { filterRegions, preferRegionGrouping, regionDescription, regionKey, regionLabel, regionOptions } from "./regions";

const locations = (...regions: (string | null)[]) => regions.map((region) => ({ region }));

describe("地域选择与自动归并", () => {
  it("精确识别常见城市、大小写和全角别名，不修改原地域", () => {
    const values = [" ＨＫ ", "HKG", "Hong　 Kong", "香港", "中国香港", "香港特别行政区"];
    const old = locations(...values);
    expect(old.map(regionKey)).toEqual(values.map(() => "香港"));
    expect(old.map((node) => node.region)).toEqual(values);
    expect(locations("广州", "长沙", "上海", "Tokyo", "大阪", "德国", "英国", "FR", "Los Angeles").map(regionKey))
      .toEqual(["内地", "内地", "内地", "日本", "日本", "欧洲", "欧洲", "欧洲", "北美"]);
    expect(regionDescription({ region: "东京" })).toBe("日本 · 东京");
    expect(regionDescription({ region: null })).toBe("未设置地域");
  });

  it("接受完整的城市名称和本地写法，带线路后缀的旧名称独立保留", () => {
    expect(locations("南京市", "哈尔滨市", "臺北", "澳門", "東京", "大阪府", "南京市-家宽").map(regionKey))
      .toEqual(["内地", "内地", "台湾", "澳门", "日本", "日本", "南京市-家宽"]);
    expect(filterRegions(regionOptions([]), "南京市")[0].name).toBe("南京");
  });

  it("自定义地域只合并同名原文，空地域有独立分组", () => {
    const names = ["沪日专线", "东京 ⇄ 香港", "HK-01", "家庭网络", "广州电信", "192.0.2.1"];
    expect(locations(...names).map(regionKey)).toEqual(names);
    expect(locations(null, "", "    ").map(regionKey)).toEqual(["", "", ""]);
    expect(regionLabel("未设置地域")).not.toBe(regionLabel(""));
    expect(preferRegionGrouping(locations("HK", "香港", "家庭网络", null))).toBe(false);
    expect(preferRegionGrouping(locations("广州", "香港", "HK"))).toBe(true);
  });

  it("选择列表优先列出既有地点并去重，可用英文名、别名和上级区域搜索", () => {
    const options = regionOptions(locations(" HK ", "香港", "Hong Kong", "家庭网络", null, "长".repeat(81)));
    const names = options.map((item) => item.name);
    expect(names.slice(0, 2)).toEqual(["香港", "家庭网络"]);
    expect(new Set(names).size).toBe(names.length);
    expect(names).not.toContain("长".repeat(81));
    expect(filterRegions(options, " hK ")[0].name).toBe("香港");
    expect(filterRegions(options, "tok")[0].name).toBe("东京");
    expect(filterRegions(options, "日本").map((item) => item.name)).toEqual(expect.arrayContaining(["日本", "东京", "大阪"]));
    expect(filterRegions(options, "家庭网络")[0].name).toBe("家庭网络");
    for (const item of options) {
      expect(regionKey({ region: item.name })).toBe(item.group);
      for (const name of item.keywords) expect(regionKey({ region: name })).toBe(item.group);
    }
  });
});
