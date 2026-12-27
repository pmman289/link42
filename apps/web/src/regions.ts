import type { NodeItem } from "./types";

type Located = Pick<NodeItem, "region">;
type Place = [name: string, ...aliases: string[]];
export type RegionOption = { name: string; group: string; keywords: string[] };

// 节点只存一个地域。目录和拓扑共用这份离线对照表，不根据节点名、IP 或线路端点猜测。
const catalog: Record<string, Place[]> = {
  内地: [
    ["内地", "中国内地", "中国大陆"], ["广州", "Guangzhou"], ["深圳", "Shenzhen"],
    ["上海", "Shanghai"], ["北京", "Beijing"], ["杭州", "Hangzhou"],
    ["长沙", "Changsha"], ["南京", "Nanjing"], ["苏州", "Suzhou"], ["宁波", "Ningbo"],
    ["成都", "Chengdu"], ["重庆", "Chongqing"], ["武汉", "Wuhan"], ["天津", "Tianjin"],
    ["青岛", "Qingdao"], ["西安", "Xi'an", "Xian"], ["厦门", "Xiamen"], ["福州", "Fuzhou"],
    ["郑州", "Zhengzhou"], ["昆明", "Kunming"], ["贵阳", "Guiyang"], ["济南", "Jinan"],
    ["大连", "Dalian"], ["沈阳", "Shenyang"], ["合肥", "Hefei"], ["南昌", "Nanchang"],
    ["哈尔滨", "Harbin"], ["长春", "Changchun"], ["石家庄", "Shijiazhuang"], ["太原", "Taiyuan"],
    ["呼和浩特", "Hohhot"], ["西宁", "Xining"], ["银川", "Yinchuan"], ["兰州", "Lanzhou"],
    ["乌鲁木齐", "Urumqi"], ["拉萨", "Lhasa"], ["南宁", "Nanning"], ["海口", "Haikou"],
    ["东莞", "Dongguan"], ["佛山", "Foshan"], ["珠海", "Zhuhai"], ["无锡", "Wuxi"],
  ],
  香港: [["香港", "中国香港", "香港特别行政区", "HK", "HKG", "Hong Kong", "HongKong"]],
  澳门: [["澳门", "澳門", "中国澳门", "澳门特别行政区", "MO", "Macau", "Macao"]],
  台湾: [["台湾", "臺灣", "台灣", "中国台湾", "TW", "Taiwan"], ["台北", "臺北", "Taipei"], ["台中", "臺中", "Taichung"], ["高雄", "Kaohsiung"]],
  日本: [
    ["日本", "JP", "Japan"], ["东京", "日本东京", "东京市", "東京", "東京都", "Tokyo", "TYO"],
    ["大阪", "日本大阪", "大阪府", "大阪市", "Osaka"],
    ["横滨", "Yokohama"], ["名古屋", "Nagoya"], ["福冈", "Fukuoka"], ["札幌", "Sapporo"],
  ],
  韩国: [["韩国", "KR", "South Korea"], ["首尔", "Seoul"], ["仁川", "Incheon"], ["釜山", "Busan"]],
  新加坡: [["新加坡", "SG", "SGP", "Singapore"]],
  东南亚: [
    ["东南亚", "Southeast Asia"], ["马来西亚", "Malaysia"], ["吉隆坡", "Kuala Lumpur"],
    ["泰国", "Thailand"], ["曼谷", "Bangkok"], ["越南", "Vietnam"], ["菲律宾", "Philippines"],
    ["印度尼西亚", "印尼", "Indonesia"], ["雅加达", "Jakarta"],
  ],
  南亚: [["南亚", "South Asia"], ["印度", "India"], ["孟买", "Mumbai"], ["新德里", "New Delhi"]],
  欧洲: [
    ["欧洲", "Europe"], ["德国", "DE", "Germany"], ["法兰克福", "德国法兰克福", "Frankfurt", "FRA"],
    ["柏林", "Berlin"], ["慕尼黑", "Munich"], ["英国", "UK", "GB", "United Kingdom"], ["伦敦", "London"],
    ["法国", "FR", "France"], ["巴黎", "Paris"], ["荷兰", "NL", "Netherlands"], ["阿姆斯特丹", "Amsterdam", "AMS"],
    ["意大利", "Italy"], ["米兰", "Milan"], ["瑞士", "Switzerland"], ["苏黎世", "Zurich"],
    ["瑞典", "Sweden"], ["斯德哥尔摩", "Stockholm"], ["西班牙", "Spain"], ["马德里", "Madrid"],
    ["波兰", "Poland"], ["华沙", "Warsaw"], ["芬兰", "Finland"], ["赫尔辛基", "Helsinki"],
  ],
  北美: [
    ["北美", "北美洲", "North America"], ["美国", "US", "USA", "United States"],
    ["洛杉矶", "美国洛杉矶", "Los Angeles", "LAX"], ["西雅图", "Seattle"], ["圣何塞", "San Jose", "SJC"],
    ["旧金山", "San Francisco"], ["纽约", "New York", "NYC"], ["芝加哥", "Chicago"], ["达拉斯", "Dallas"],
    ["加拿大", "Canada"], ["多伦多", "Toronto"], ["温哥华", "Vancouver"], ["墨西哥", "Mexico"],
  ],
  南美: [["南美", "南美洲", "South America"], ["巴西", "Brazil"], ["圣保罗", "Sao Paulo", "São Paulo"], ["智利", "Chile"], ["阿根廷", "Argentina"]],
  大洋洲: [["大洋洲", "Oceania"], ["澳大利亚", "澳洲", "Australia"], ["悉尼", "Sydney"], ["墨尔本", "Melbourne"], ["新西兰", "New Zealand"], ["奥克兰", "Auckland"]],
  中东: [["中东", "Middle East"], ["阿联酋", "UAE"], ["迪拜", "Dubai"]],
  非洲: [["非洲", "Africa"], ["南非", "South Africa"], ["约翰内斯堡", "Johannesburg"], ["开普敦", "Cape Town"]],
};

function normalize(value: string) {
  return value.normalize("NFKC").trim().replace(/\s+/g, " ").toLowerCase();
}

const places: RegionOption[] = [];
const lookup = new Map<string, RegionOption>();
for (const [group, entries] of Object.entries(catalog)) {
  for (const [name, ...aliases] of entries) {
    if (group === "内地" && name !== group) aliases.push(name + "市");
    const keywords = [name, ...aliases].map(normalize);
    const option = { name, group, keywords };
    places.push(option);
    for (const key of keywords) lookup.set(key, option);
  }
}

export function regionKey(node: Located): string {
  const raw = node.region?.trim() || "";
  return lookup.get(normalize(raw))?.group ?? raw;
}

export function regionOptionName(value: string): string {
  return lookup.get(normalize(value))?.name ?? value.trim();
}

/** 至少两个可识别的组才有跨区关系可看。未设置地域和自定义标签不触发自动切换。 */
export function preferRegionGrouping(nodes: Located[]): boolean {
  let first: string | undefined;
  for (const node of nodes) {
    const group = lookup.get(normalize(node.region ?? ""))?.group;
    if (!group) continue;
    if (first && first !== group) return true;
    first = group;
  }
  return false;
}

export function regionLabel(key: string): string {
  return key === "未设置地域" ? "「未设置地域」" : key || "未设置地域";
}

export function regionDescription(node: Located): string {
  const raw = node.region?.trim() || "";
  const group = regionKey(node);
  return raw === group ? regionLabel(group) : group + " · " + raw;
}

/** HTML 单行文本框会去掉换行符。编辑其他字段时保留旧值的精确内容。 */
export function regionInputValue(raw: string | null | undefined) {
  return raw?.replace(/[\r\n]/g, "").trim() || null;
}

const favorites = ["香港", "广州", "东京", "上海", "新加坡", "北京", "洛杉矶", "法兰克福"];

/** 先列出已使用的地域。别名只显示一条标准选项，自定义名称仍可复用。 */
export function regionOptions(nodes: Located[]) {
  const result = new Map<string, RegionOption>();
  for (const node of nodes) {
    const raw = node.region?.trim();
    if (!raw || raw.length > 80 || /[\x00-\x1f\x7f]/.test(raw)) continue;
    const key = normalize(raw);
    const item = lookup.get(key) ?? { name: raw, group: raw, keywords: [key] };
    result.set(item.name, item);
  }
  for (const name of favorites) result.set(name, lookup.get(name)!);
  for (const item of places) result.set(item.name, item);
  return Array.from(result.values());
}

export function filterRegions(options: RegionOption[], text: string) {
  const query = normalize(text);
  if (!query) return options;
  const match = lookup.get(query);
  const filtered = options.filter((item) => item !== match && (item.group.includes(query)
    || item.keywords.some((keyword) => keyword.includes(query))));
  return match ? [match, ...filtered] : filtered;
}
