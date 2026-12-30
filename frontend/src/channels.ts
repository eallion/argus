export type ChannelType =
  | "telegram"
  | "pushplus"
  | "bark"
  | "discord"
  | "slack"
  | "smtp"
  | "ntfy"
  | "gotify"
  | "webhook"
  | "custom";

export interface ChannelFormState {
  type: ChannelType;
  tgToken: string;
  tgChatId: string;
  pushplusToken: string;
  pushplusMethod: string;
  pushplusChannel: string;
  pushplusTemplate: string;
  pushplusTopic: string;
  pushplusOption: string;
  pushplusTo: string;
  pushplusHost: string;
  barkKey: string;
  barkHost: string;
  discordUrl: string;
  slackUrl: string;
  smtpHost: string;
  smtpPort: string;
  smtpUser: string;
  smtpPass: string;
  smtpFrom: string;
  smtpTo: string;
  smtpSubject: string;
  ntfyTopic: string;
  ntfyHost: string;
  gotifyHost: string;
  gotifyToken: string;
  gotifyTls: boolean;
  webhookUrl: string;
  customUrl: string;
}

export const CHANNEL_TYPE_LABELS: Array<{ value: ChannelType; label: string }> = [
  { value: "telegram", label: "Telegram 机器人 (Bot Token + Chat ID)" },
  { value: "pushplus", label: "PushPlus 推送加 (微信/App/多渠道)" },
  { value: "bark", label: "Bark (iOS 即时推送)" },
  { value: "discord", label: "Discord Webhook" },
  { value: "slack", label: "Slack Webhook" },
  { value: "smtp", label: "邮件 (SMTP)" },
  { value: "ntfy", label: "Ntfy 订阅主题" },
  { value: "gotify", label: "Gotify" },
  { value: "webhook", label: "通用 Webhook (HTTP POST)" },
  { value: "custom", label: "高级 Shoutrrr URL" },
];

export function emptyChannelForm(): ChannelFormState {
  return {
    type: "telegram",
    tgToken: "",
    tgChatId: "",
    pushplusToken: "",
    pushplusMethod: "POST",
    pushplusChannel: "wechat",
    pushplusTemplate: "markdown",
    pushplusTopic: "",
    pushplusOption: "",
    pushplusTo: "",
    pushplusHost: "www.pushplus.plus",
    barkKey: "",
    barkHost: "api.day.app",
    discordUrl: "",
    slackUrl: "",
    smtpHost: "",
    smtpPort: "587",
    smtpUser: "",
    smtpPass: "",
    smtpFrom: "",
    smtpTo: "",
    smtpSubject: "",
    ntfyTopic: "",
    ntfyHost: "ntfy.sh",
    gotifyHost: "",
    gotifyToken: "",
    gotifyTls: true,
    webhookUrl: "",
    customUrl: "",
  };
}

export interface ParsedChannelInfo {
  type: string;
  badge:
    | "blue"
    | "green"
    | "purple"
    | "orange"
    | "neutral"
    | "info"
    | "success"
    | "warning"
    | "secondary";
  desc: string;
  raw: string;
}

export function parseShoutrrrUrl(rawUrl: string): ParsedChannelInfo | null {
  if (!rawUrl) return null;
  const str = rawUrl.trim();
  try {
    if (str.startsWith("telegram://")) {
      const atIdx = str.indexOf("@");
      const token = atIdx > 11 ? str.slice(11, atIdx) : "";
      let desc = "Telegram 机器人";
      try {
        const u = new URL(str);
        const ch = u.searchParams.get("channels") || u.searchParams.get("chats") || "";
        const tokenPreview =
          token.length > 8 ? `${token.slice(0, 4)}...${token.slice(-4)}` : token;
        desc = `Chat ID: ${ch || "默认"} · Token: ${tokenPreview}`;
      } catch {
        desc = str;
      }
      return { type: "Telegram", badge: "blue", desc, raw: str };
    }
    if (str.startsWith("pushplus://")) {
      let desc = "PushPlus 推送加";
      try {
        const u = new URL(str.replace("pushplus://", "http://"));
        const token = u.pathname.replace(/^\//, "") || u.hostname || "";
        const tokenPreview =
          token.length > 8 ? `${token.slice(0, 4)}...${token.slice(-4)}` : token;
        const method = (u.searchParams.get("method") || "POST").toUpperCase();
        const ch = u.searchParams.get("channel") || "wechat";
        const tpl = u.searchParams.get("template") || "markdown";
        desc = `渠道: ${ch} (${method}) · Token: ${tokenPreview} · 模板: ${tpl}`;
      } catch {
        desc = str;
      }
      return { type: "PushPlus", badge: "green", desc, raw: str };
    }
    if (str.startsWith("bark://")) {
      const atIdx = str.indexOf("@");
      const key = atIdx > 7 ? str.slice(7, atIdx) : "";
      const hostPart =
        atIdx > -1 ? str.slice(atIdx + 1).replace(/\/.*$/, "") : "api.day.app";
      const keyPreview =
        key.length > 8 ? `${key.slice(0, 4)}...${key.slice(-4)}` : key;
      return {
        type: "Bark (iOS)",
        badge: "blue",
        desc: `服务器: ${hostPart} · 设备: ${keyPreview}`,
        raw: str,
      };
    }
    if (str.startsWith("discord://")) {
      const atIdx = str.indexOf("@");
      const whId = atIdx > -1 ? str.slice(atIdx + 1).replace(/\/.*$/, "") : "";
      return {
        type: "Discord",
        badge: "purple",
        desc: `Webhook ID: ${whId}`,
        raw: str,
      };
    }
    if (str.startsWith("slack://")) {
      return {
        type: "Slack",
        badge: "orange",
        desc: "Slack Incoming Webhook",
        raw: str,
      };
    }
    if (str.startsWith("smtp://") || str.startsWith("smtps://")) {
      let desc = "SMTP 邮件";
      try {
        const u = new URL(
          str.replace("smtps://", "http://").replace("smtp://", "http://"),
        );
        const to = u.searchParams.get("to") || u.searchParams.get("toAddresses") || "";
        const sub = u.searchParams.get("subject") || "";
        desc = `收件人: ${decodeURIComponent(to)} (${u.host})`;
        if (sub) desc += ` · 主题: ${decodeURIComponent(sub)}`;
      } catch {
        desc = str;
      }
      return { type: "邮件 (SMTP)", badge: "success", desc, raw: str };
    }
    if (str.startsWith("ntfy://")) {
      const parts = str.replace("ntfy://", "").split("/");
      const host = parts[0] || "ntfy.sh";
      const topic = parts.slice(1).join("/") || "";
      return {
        type: "Ntfy",
        badge: "blue",
        desc: `Topic: ${topic} (${host})`,
        raw: str,
      };
    }
    if (str.startsWith("gotify://") || str.startsWith("gotifys://")) {
      const isTLS = str.startsWith("gotifys://");
      const clean = str.replace(/^gotifys?:\/\//, "");
      const parts = clean.split("/");
      const host = parts[0] || "";
      const token = parts.slice(1).join("/") || "";
      const tokenPreview =
        token.length > 8 ? `${token.slice(0, 4)}...${token.slice(-4)}` : token;
      return {
        type: "Gotify",
        badge: "blue",
        desc: `服务器: ${host} (${isTLS ? "HTTPS" : "HTTP"}) · Token: ${tokenPreview}`,
        raw: str,
      };
    }
    if (str.startsWith("generic+")) {
      return {
        type: "通用 Webhook",
        badge: "purple",
        desc: str.replace("generic+", ""),
        raw: str,
      };
    }
  } catch (e) {
    console.error("Error parsing shoutrrr URL", e);
  }
  return { type: "自定义 Shoutrrr", badge: "neutral", desc: str, raw: str };
}

export interface BuildChannelResult {
  url?: string;
  error?: string;
}

export function splitSmtpFrom(raw: string): { name: string; address: string } {
  const value = raw.trim();
  if (!value) return { name: "", address: "" };
  const match = value.match(/^(.*?)\s*<\s*([^<>\s]+)\s*>$/);
  if (match) {
    let name = (match[1] || "").trim();
    if (
      (name.startsWith("'") && name.endsWith("'")) ||
      (name.startsWith('"') && name.endsWith('"'))
    ) {
      name = name.slice(1, -1).trim();
    }
    return { name, address: (match[2] || "").trim() };
  }
  return { name: "", address: value };
}

export function formatSmtpFrom(name: string, address: string): string {
  const n = name.trim();
  const a = address.trim();
  if (!a) return n;
  if (!n) return a;
  return `'${n}' <${a}>`;
}

export function buildChannelUrl(form: ChannelFormState): BuildChannelResult {
  let url = "";
  const t = form.type;

  if (t === "telegram") {
    const token = form.tgToken.trim();
    const chatId = form.tgChatId.trim();
    if (!token || !chatId) {
      return { error: "请填写 Telegram Bot Token 和 Chat ID" };
    }
    url = `telegram://${token}@telegram?channels=${chatId}`;
  } else if (t === "pushplus") {
    const token = form.pushplusToken.trim();
    const method = (form.pushplusMethod || "POST").trim().toUpperCase();
    const channel = form.pushplusChannel.trim() || "wechat";
    const template = form.pushplusTemplate.trim() || "markdown";
    const topic = form.pushplusTopic.trim();
    const option = form.pushplusOption.trim();
    const to = form.pushplusTo.trim();
    let host = form.pushplusHost.trim() || "www.pushplus.plus";
    host = host.replace(/^https?:\/\//, "").replace(/\/+$/, "");
    if (!token) return { error: "请填写 PushPlus 用户 Token" };

    const qParts: string[] = [];
    if (method !== "POST") qParts.push(`method=${encodeURIComponent(method)}`);
    if (channel && channel !== "wechat") {
      qParts.push(`channel=${encodeURIComponent(channel)}`);
    }
    if (template && template !== "markdown") {
      qParts.push(`template=${encodeURIComponent(template)}`);
    }
    if (topic) qParts.push(`topic=${encodeURIComponent(topic)}`);
    if (option) qParts.push(`option=${encodeURIComponent(option)}`);
    if (to) qParts.push(`to=${encodeURIComponent(to)}`);
    const qStr = qParts.length > 0 ? `?${qParts.join("&")}` : "";
    if (host && host !== "www.pushplus.plus") {
      url = `pushplus://${host}/${token}${qStr}`;
    } else {
      url = `pushplus://${token}${qStr}`;
    }
  } else if (t === "bark") {
    const key = form.barkKey.trim();
    let host = form.barkHost.trim() || "api.day.app";
    host = host.replace(/^https?:\/\//, "").replace(/\/+$/, "");
    if (!key) return { error: "请填写 Bark Device Key" };
    url = `bark://${key}@${host}/`;
  } else if (t === "discord") {
    const raw = form.discordUrl.trim();
    if (!raw) return { error: "请填写 Discord Webhook 地址" };
    const match = raw.match(/webhooks\/(\d+)\/([a-zA-Z0-9_-]+)/);
    if (match) {
      url = `discord://${match[2]}@${match[1]}`;
    } else if (raw.startsWith("discord://")) {
      url = raw;
    } else {
      return { error: "Discord Webhook 格式不正确，需包含 webhooks/{id}/{token}" };
    }
  } else if (t === "slack") {
    const raw = form.slackUrl.trim();
    if (!raw) return { error: "请填写 Slack Webhook 地址" };
    const match = raw.match(/services\/([a-zA-Z0-9]+)\/([a-zA-Z0-9]+)\/([a-zA-Z0-9]+)/);
    if (match) {
      url = `slack://${match[1]}/${match[2]}/${match[3]}`;
    } else if (raw.startsWith("slack://")) {
      url = raw;
    } else {
      return { error: "Slack Webhook 格式不正确，需包含 services/{a}/{b}/{c}" };
    }
  } else if (t === "smtp") {
    const host = form.smtpHost.trim();
    const port = form.smtpPort.trim() || "587";
    const user = form.smtpUser.trim();
    const pass = form.smtpPass.trim();
    const from = form.smtpFrom.trim();
    const to = form.smtpTo.trim();
    const subject = form.smtpSubject.trim();
    if (!host || !to) {
      return { error: "请至少填写 SMTP 服务器与收件人邮箱" };
    }
    const encUser = encodeURIComponent(user);
    const encPass = encodeURIComponent(pass);
    const { name: fromName, address: fromAddress } = splitSmtpFrom(from);
    const encTo = encodeURIComponent(to);
    const qParts: string[] = [];
    if (fromAddress) qParts.push(`from=${encodeURIComponent(fromAddress)}`);
    if (fromName) qParts.push(`fromname=${encodeURIComponent(fromName)}`);
    if (to) qParts.push(`to=${encTo}`);
    if (subject) qParts.push(`subject=${encodeURIComponent(subject)}`);
    const qStr = qParts.length > 0 ? `?${qParts.join("&")}` : "";
    if (user) {
      url = `smtp://${encUser}:${encPass}@${host}:${port}/${qStr}`;
    } else {
      url = `smtp://${host}:${port}/${qStr}`;
    }
  } else if (t === "ntfy") {
    const topic = form.ntfyTopic.trim();
    let host = form.ntfyHost.trim() || "ntfy.sh";
    host = host.replace(/^https?:\/\//, "").replace(/\/+$/, "");
    if (!topic) return { error: "请填写 Ntfy 订阅 Topic" };
    url = `ntfy://${host}/${topic}`;
  } else if (t === "gotify") {
    let host = form.gotifyHost.trim();
    const token = form.gotifyToken.trim();
    const useTLS = form.gotifyTls;
    host = host.replace(/^https?:\/\//, "").replace(/\/+$/, "");
    if (!host || !token) {
      return { error: "请填写 Gotify 服务器地址和 App Token" };
    }
    const scheme = useTLS ? "gotifys" : "gotify";
    url = `${scheme}://${host}/${token}`;
  } else if (t === "webhook") {
    const raw = form.webhookUrl.trim();
    if (!raw) return { error: "请填写 Webhook 地址" };
    url = raw.startsWith("generic+") ? raw : `generic+${raw}`;
  } else if (t === "custom") {
    const raw = form.customUrl.trim();
    if (!raw) return { error: "请填写 Shoutrrr URL" };
    url = raw;
  }

  return { url };
}

export function parseChannelToForm(rawUrl: string): {
  type: ChannelType;
  form: ChannelFormState;
} {
  const base = emptyChannelForm();
  const str = rawUrl.trim();
  const withType = (type: ChannelType): ChannelFormState => ({
    ...base,
    type,
  });

  try {
    if (str.startsWith("telegram://")) {
      const form = withType("telegram");
      const atIdx = str.indexOf("@");
      form.tgToken = atIdx > 11 ? str.slice(11, atIdx) : "";
      const u = new URL(str);
      form.tgChatId = u.searchParams.get("channels") || u.searchParams.get("chats") || "";
      return { type: "telegram", form };
    }
    if (str.startsWith("pushplus://")) {
      const form = withType("pushplus");
      const u = new URL(str.replace("pushplus://", "http://"));
      const token = u.pathname.replace(/^\//, "") || u.hostname || "";
      form.pushplusToken = token;
      form.pushplusMethod = (u.searchParams.get("method") || "POST").toUpperCase();
      form.pushplusChannel = u.searchParams.get("channel") || "wechat";
      form.pushplusTemplate = u.searchParams.get("template") || "markdown";
      form.pushplusTopic = u.searchParams.get("topic") || "";
      form.pushplusOption = u.searchParams.get("option") || "";
      form.pushplusTo = u.searchParams.get("to") || "";
      form.pushplusHost =
        u.hostname && u.hostname !== "www.pushplus.plus" && u.hostname !== token
          ? u.hostname
          : "www.pushplus.plus";
      return { type: "pushplus", form };
    }
    if (str.startsWith("bark://")) {
      const form = withType("bark");
      const atIdx = str.indexOf("@");
      form.barkKey = atIdx > 7 ? str.slice(7, atIdx) : "";
      form.barkHost =
        atIdx > -1 ? str.slice(atIdx + 1).replace(/\/.*$/, "") : "api.day.app";
      return { type: "bark", form };
    }
    if (str.startsWith("discord://")) {
      const form = withType("discord");
      const atIdx = str.indexOf("@");
      const whId = atIdx > -1 ? str.slice(atIdx + 1).replace(/\/.*$/, "") : "";
      const token = atIdx > 10 ? str.slice(10, atIdx) : "";
      form.discordUrl = `https://discord.com/api/webhooks/${whId}/${token}`;
      return { type: "discord", form };
    }
    if (str.startsWith("slack://")) {
      const form = withType("slack");
      const parts = str.replace("slack://", "").split("/");
      if (parts.length >= 3) {
        form.slackUrl = `https://hooks.slack.com/services/${parts[0]}/${parts[1]}/${parts[2]}`;
      } else {
        form.slackUrl = str;
      }
      return { type: "slack", form };
    }
    if (str.startsWith("smtp://") || str.startsWith("smtps://")) {
      const form = withType("smtp");
      const u = new URL(
        str.replace("smtps://", "http://").replace("smtp://", "http://"),
      );
      form.smtpHost = u.hostname || "";
      form.smtpPort = u.port || "587";
      form.smtpUser = decodeURIComponent(u.username || "");
      form.smtpPass = decodeURIComponent(u.password || "");
      const rawFrom = decodeURIComponent(
        u.searchParams.get("from") || u.searchParams.get("fromAddress") || "",
      );
      const rawFromName = decodeURIComponent(
        u.searchParams.get("fromname") || "",
      );
      const parsedFrom = splitSmtpFrom(rawFrom);
      form.smtpFrom = formatSmtpFrom(
        rawFromName || parsedFrom.name,
        parsedFrom.address || rawFrom,
      );
      form.smtpTo = decodeURIComponent(
        u.searchParams.get("to") || u.searchParams.get("toAddresses") || "",
      );
      form.smtpSubject = decodeURIComponent(u.searchParams.get("subject") || "");
      return { type: "smtp", form };
    }
    if (str.startsWith("ntfy://")) {
      const form = withType("ntfy");
      const parts = str.replace("ntfy://", "").split("/");
      form.ntfyHost = parts[0] || "ntfy.sh";
      form.ntfyTopic = parts.slice(1).join("/") || "";
      return { type: "ntfy", form };
    }
    if (str.startsWith("gotify://") || str.startsWith("gotifys://")) {
      const form = withType("gotify");
      const isTLS = str.startsWith("gotifys://");
      const clean = str.replace(/^gotifys?:\/\//, "");
      const parts = clean.split("/");
      form.gotifyHost = parts[0] || "";
      form.gotifyToken = parts.slice(1).join("/") || "";
      form.gotifyTls = isTLS;
      return { type: "gotify", form };
    }
    if (str.startsWith("generic+")) {
      const form = withType("webhook");
      form.webhookUrl = str.replace("generic+", "");
      return { type: "webhook", form };
    }
  } catch (err) {
    console.warn("Error auto parsing channel URL for editing", err);
  }

  const form = withType("custom");
  form.customUrl = str;
  return { type: "custom", form };
}

export const DNS_PROVIDER_PERMISSIONS: Record<
  string,
  { title: string; detail: string }
> = {
  cloudflare: {
    title: "Cloudflare 权限要求与凭证说明",
    detail:
      "1. 推荐使用 API Token，需具备权限：Zone.DNS:Read (只读) 与 Zone.Zone:Read (区域读取，用于匹配 ZoneID)。若未配置 Zone 读取权限，可手动在规则中填写 Zone ID。\n2. 若使用 Global API Key (37 位十六进制)，必须同时在 Secret/邮箱 处填写绑定的 Cloudflare 账号邮箱。",
  },
  aliyun: {
    title: "阿里云 DNS (Alidns) 权限要求",
    detail:
      "RAM 访问控制策略需包含系统策略 AliyunDNSReadOnlyAccess (包含 DescribeDomainRecords、DescribeDomains 等只读 Action)。",
  },
  aliyun_esa: {
    title: "阿里云 ESA 权限要求",
    detail:
      "RAM 访问控制策略需包含系统策略 AliyunESAReadOnlyAccess (包含 ListSites、ListRecords 等只读 Action)。",
  },
  tencent: {
    title: "腾讯云 DNSPod 权限要求",
    detail:
      "CAM 访问策略需包含系统策略 QcloudDNSPodReadOnlyAccess (或包含 dnspod:DescribeRecordList、dnspod:DescribeDomainList 等只读权限)。",
  },
  dnspod_token: {
    title: "DNSPod 经典 Token 权限要求",
    detail: "需在 DNSPod 控制台创建并开启对应主域名的只读读取权限 Token (ID,Token)。",
  },
  edgeone: {
    title: "腾讯云 EdgeOne 权限要求",
    detail:
      "CAM 策略需包含系统策略 QcloudTEOReadOnlyAccess (EdgeOne 边缘安全加速平台只读权限)。",
  },
  volcengine: {
    title: "火山引擎 DNS 权限要求",
    detail:
      "火山引擎 IAM 访问控制策略需包含系统策略 DNSReadOnlyAccess (包含 dns:ListZones 与 dns:ListRecords 只读权限)。",
  },
  huawei: {
    title: "华为云 DNS 权限要求",
    detail: "IAM 用户权限需包含系统策略 DNS ReadOnlyAccess (云解析服务只读权限)。",
  },
  aws_route53: {
    title: "AWS Route 53 权限要求",
    detail:
      "AWS IAM Policy 需包含 route53:ListHostedZones, route53:ListHostedZonesByName 与 route53:ListResourceRecordSets 只读权限。",
  },
  godaddy: {
    title: "GoDaddy 权限要求",
    detail: "需申请 Production 生产环境的 API Key & Secret，具备 Domains 读取权限。",
  },
  digitalocean: {
    title: "DigitalOcean 权限要求",
    detail: "Personal Access Token 需勾选 Read (只读) 作用域权限。",
  },
  vultr: {
    title: "Vultr 权限要求",
    detail:
      "需在 Vultr 账户后台生成 API Key，并将本监控系统的出口 IP 加入白名单。",
  },
};

export const DNS_CUSTOM_PROVIDER_LABELS: Array<{ value: string; label: string }> = [
  { value: "custom_cloudflare", label: "Cloudflare (API Token / Global Key)" },
  { value: "custom_aliyun", label: "阿里云 DNS (Alidns - AK/SK)" },
  { value: "custom_aliyun_esa", label: "阿里云 ESA (边缘安全加速 - AK/SK)" },
  { value: "custom_tencent", label: "腾讯云 DNSPod (API 3.0 - SecretId/Key)" },
  { value: "custom_dnspod_token", label: "DNSPod 经典 Token (ID,Token)" },
  { value: "custom_edgeone", label: "腾讯云 EdgeOne (边缘加速 - SecretId/Key)" },
  { value: "custom_volcengine", label: "火山引擎 DNS (TrafficRoute - AK/SK)" },
  { value: "custom_huawei", label: "华为云 DNS (IAM Token)" },
  { value: "custom_aws_route53", label: "AWS Route 53 (AccessKey / Secret)" },
  { value: "custom_godaddy", label: "GoDaddy (Key / Secret)" },
  { value: "custom_digitalocean", label: "DigitalOcean (Access Token)" },
  { value: "custom_vultr", label: "Vultr (API Key)" },
];

export const DNS_PROVIDER_TYPE_LABELS: Array<{ value: string; label: string }> = [
  { value: "cloudflare", label: "Cloudflare (API Token / Global Key)" },
  { value: "aliyun", label: "阿里云 DNS (Alidns - AK/SK)" },
  { value: "aliyun_esa", label: "阿里云 ESA (边缘安全加速 - AK/SK)" },
  { value: "tencent", label: "腾讯云 DNSPod (API 3.0 - SecretId/Key)" },
  { value: "dnspod_token", label: "DNSPod 经典 Token (ID,Token)" },
  { value: "edgeone", label: "腾讯云 EdgeOne (边缘加速 - SecretId/Key)" },
  { value: "volcengine", label: "火山引擎 DNS (TrafficRoute - AK/SK)" },
  { value: "huawei", label: "华为云 DNS (IAM Token)" },
  { value: "aws_route53", label: "AWS Route 53 (AccessKey / Secret)" },
  { value: "godaddy", label: "GoDaddy (Key / Secret)" },
  { value: "digitalocean", label: "DigitalOcean (Access Token)" },
  { value: "vultr", label: "Vultr (API Key)" },
];
