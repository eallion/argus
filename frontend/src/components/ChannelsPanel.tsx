import { useState } from "react";
import {
  Badge,
  Button,
  Checkbox,
  Input,
  InputArea,
  Select,
} from "@cloudflare/kumo";
import {
  CaretDown,
  CaretUp,
  PencilSimple,
  Play,
  Plus,
  Trash,
} from "@phosphor-icons/react";
import type { BadgeVariant } from "@cloudflare/kumo";
import {
  CHANNEL_TYPE_LABELS,
  buildChannelUrl,
  emptyChannelForm,
  parseChannelToForm,
  parseShoutrrrUrl,
  type ChannelFormState,
  type ChannelType,
} from "../channels";
import { settingsApi } from "../api";
import { toast } from "../toast";

interface ChannelsPanelProps {
  channels: string[];
  onChange: (next: string[]) => void;
  requestConfirm: (options: {
    title?: string;
    message: string;
    okText?: string;
    cancelText?: string;
    danger?: boolean;
  }) => Promise<boolean>;
}

const CHANNEL_TYPE_ITEMS = Object.fromEntries(
  CHANNEL_TYPE_LABELS.map((x) => [x.value, x.label]),
);

function clearSensitiveFields(form: ChannelFormState): ChannelFormState {
  const next = { ...form };
  switch (form.type) {
    case "telegram":
      next.tgToken = "";
      next.tgChatId = "";
      break;
    case "pushplus":
      next.pushplusToken = "";
      next.pushplusTopic = "";
      next.pushplusOption = "";
      next.pushplusTo = "";
      break;
    case "bark":
      next.barkKey = "";
      break;
    case "discord":
      next.discordUrl = "";
      break;
    case "slack":
      next.slackUrl = "";
      break;
    case "smtp":
      next.smtpPass = "";
      break;
    case "ntfy":
      next.ntfyTopic = "";
      break;
    case "gotify":
      next.gotifyToken = "";
      break;
    case "webhook":
      next.webhookUrl = "";
      break;
    case "custom":
      next.customUrl = "";
      break;
  }
  return next;
}

export function ChannelsPanel({
  channels,
  onChange,
  requestConfirm,
}: ChannelsPanelProps) {
  const [form, setForm] = useState<ChannelFormState>(() => emptyChannelForm());
  const [editingIndex, setEditingIndex] = useState<number | null>(null);
  const [testingIndex, setTestingIndex] = useState<number | null>(null);
  const [addOpen, setAddOpen] = useState(false);

  const update = (patch: Partial<ChannelFormState>) =>
    setForm((prev) => ({ ...prev, ...patch }));

  const resetForm = () => {
    setEditingIndex(null);
    setForm((prev) => ({ ...emptyChannelForm(), type: prev.type }));
    setAddOpen(false);
  };

  const handleAdd = () => {
    const { url, error } = buildChannelUrl(form);
    if (error) {
      toast(error, "error");
      return;
    }
    if (!url) return;
    if (editingIndex !== null && editingIndex < channels.length) {
      const next = [...channels];
      next[editingIndex] = url;
      onChange(next);
      toast("通知渠道配置修改已保存", "success");
      setEditingIndex(null);
      setForm((prev) => ({ ...emptyChannelForm(), type: prev.type }));
      setAddOpen(false);
    } else {
      onChange([...channels, url]);
      toast("已添加通知渠道配置", "success");
      setForm((prev) => clearSensitiveFields(prev));
    }
  };

  const handleEdit = (index: number) => {
    const raw = channels[index];
    if (!raw) return;
    const parsed = parseChannelToForm(raw);
    setForm(parsed.form);
    setEditingIndex(index);
    setAddOpen(true);
  };

  const handleRemove = async (index: number) => {
    const ok = await requestConfirm({
      title: "删除通知渠道",
      message: "确定要删除此通知渠道吗？保存设置后生效。",
      okText: "删除",
      danger: true,
    });
    if (!ok) return;
    const next = channels.filter((_, i) => i !== index);
    if (editingIndex === index) {
      resetForm();
    } else if (editingIndex !== null && editingIndex > index) {
      setEditingIndex(editingIndex - 1);
    }
    onChange(next);
  };

  const handleTest = async (index: number) => {
    const raw = channels[index];
    if (!raw) return;
    setTestingIndex(index);
    try {
      const res = await settingsApi.testNotificationSilent(raw);
      toast(res.message || "该渠道测试通知已发送成功", "success");
    } catch (err: any) {
      toast(err?.message || "该渠道测试通知发送失败", "error");
    } finally {
      setTestingIndex(null);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <div>
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <span className="text-sm font-medium text-kumo-strong">
            已启用的通知渠道
          </span>
          <a
            href="https://containrrr.dev/shoutrrr/services/overview/"
            target="_blank"
            rel="noopener noreferrer"
            className="text-xs text-kumo-link underline underline-offset-2"
          >
            官方支持服务及 URL 格式文档 ↗
          </a>
        </div>
        {channels.length === 0 ? (
          <div className="rounded-lg border border-dashed border-kumo-line bg-kumo-recessed px-4 py-5 text-center text-xs text-kumo-subtle">
            暂未配置任何通知渠道，请在下方选择渠道添加。
          </div>
        ) : (
          <div className="flex flex-col gap-2">
            {channels.map((rawUrl, index) => {
              const info = parseShoutrrrUrl(rawUrl);
              if (!info) return null;
              const isEditing = editingIndex === index;
              return (
                <div
                  key={`${rawUrl}-${index}`}
                  className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2.5 ${
                    isEditing
                      ? "border-kumo-brand bg-kumo-info-tint"
                      : "border-kumo-line bg-kumo-base"
                  }`}
                >
                  <div className="flex min-w-0 flex-1 items-center gap-2">
                    <Badge variant={info.badge as BadgeVariant}>
                      {info.type}
                    </Badge>
                    <span
                      className="min-w-0 flex-1 truncate text-xs text-kumo-default"
                      title={info.raw}
                    >
                      {info.desc}
                    </span>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <Button
                      variant="secondary"
                      size="xs"
                      icon={<Play size={12} />}
                      loading={testingIndex === index}
                      onClick={() => void handleTest(index)}
                      title="单独测试此通知渠道"
                    >
                      测试
                    </Button>
                    <Button
                      variant="secondary"
                      size="xs"
                      icon={<PencilSimple size={12} />}
                      onClick={() => handleEdit(index)}
                      title="编辑修改此渠道配置"
                    >
                      修改
                    </Button>
                    <Button
                      variant="ghost"
                      size="xs"
                      icon={<Trash size={12} />}
                      onClick={() => void handleRemove(index)}
                      title="删除此渠道"
                      className="text-kumo-danger"
                    >
                      删除
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      <div className="rounded-xl border border-kumo-line bg-kumo-elevated">
        <button
          type="button"
          onClick={() => setAddOpen((v) => !v)}
          aria-expanded={addOpen}
          className="flex w-full items-center justify-between gap-2 px-4 py-3 text-left"
        >
          <span className="text-sm font-semibold text-kumo-strong">
            添加新通知渠道
          </span>
          {addOpen ? <CaretUp size={16} /> : <CaretDown size={16} />}
        </button>
        {addOpen && (
          <div className="border-t border-kumo-line px-4 pb-4 pt-3">
        <Select
          label="选择通知类型"
          className="w-full"
          value={form.type}
          onValueChange={(v) =>
            update({ type: (v ?? "telegram") as ChannelType })
          }
          items={CHANNEL_TYPE_ITEMS}
        />

        <div className="mt-4 flex flex-col gap-4">
          {form.type === "telegram" && (
            <div className="flex flex-col gap-4">
              <Input
                label="Bot Token"
                placeholder="例如: 123456:ABC-DEF1234ghIkl..."
                value={form.tgToken}
                onChange={(e) => update({ tgToken: e.target.value })}
              />
              <Input
                label="Chat ID / 频道 ID"
                placeholder="例如: -1001234567890"
                value={form.tgChatId}
                onChange={(e) => update({ tgChatId: e.target.value })}
              />
            </div>
          )}

          {form.type === "bark" && (
            <div className="flex flex-col gap-4">
              <Input
                label="Device Key (设备密钥)"
                placeholder="在 Bark App 中获取的 Device Key"
                value={form.barkKey}
                onChange={(e) => update({ barkKey: e.target.value })}
              />
              <Input
                label="服务器域名 (可选，默认 api.day.app)"
                placeholder="api.day.app"
                value={form.barkHost}
                onChange={(e) => update({ barkHost: e.target.value })}
              />
            </div>
          )}

          {form.type === "discord" && (
            <Input
              label="Discord Webhook 完整地址"
              placeholder="https://discord.com/api/webhooks/..."
              description="直接粘贴 Discord 频道的 Webhook 地址，系统会自动转换"
              value={form.discordUrl}
              onChange={(e) => update({ discordUrl: e.target.value })}
            />
          )}

          {form.type === "slack" && (
            <Input
              label="Slack Webhook 完整地址"
              placeholder="https://hooks.slack.com/services/..."
              value={form.slackUrl}
              onChange={(e) => update({ slackUrl: e.target.value })}
            />
          )}

          {form.type === "smtp" && (
            <div className="flex flex-col gap-4">
              <Input
                label="SMTP 服务器"
                placeholder="例如: smtp.example.com"
                value={form.smtpHost}
                onChange={(e) => update({ smtpHost: e.target.value })}
              />
              <Input
                label="端口"
                placeholder="587"
                value={form.smtpPort}
                onChange={(e) => update({ smtpPort: e.target.value })}
              />
              <Input
                label="用户名 / 邮箱"
                placeholder="user@example.com"
                value={form.smtpUser}
                onChange={(e) => update({ smtpUser: e.target.value })}
              />
              <Input
                label="密码 / 授权码"
                type="password"
                placeholder="••••••••"
                value={form.smtpPass}
                onChange={(e) => update({ smtpPass: e.target.value })}
              />
              <Input
                label="发件人 (From)"
                placeholder="'Argus 告警' <alert@example.com>"
                description="支持带名称格式：'名称' <邮箱>，也支持只填邮箱"
                value={form.smtpFrom}
                onChange={(e) => update({ smtpFrom: e.target.value })}
              />
              <Input
                label="收件人 (To)"
                placeholder="admin@example.com"
                value={form.smtpTo}
                onChange={(e) => update({ smtpTo: e.target.value })}
              />
              <Input
                label="邮件主题 (可选)"
                placeholder="留空则自动使用通知标题，例如: [Argus 监控告警]"
                value={form.smtpSubject}
                onChange={(e) => update({ smtpSubject: e.target.value })}
              />
            </div>
          )}

          {form.type === "ntfy" && (
            <div className="flex flex-col gap-4">
              <Input
                label="订阅 Topic 主题名"
                placeholder="例如: my_ssl_alerts"
                value={form.ntfyTopic}
                onChange={(e) => update({ ntfyTopic: e.target.value })}
              />
              <Input
                label="服务器域名 (可选，默认 ntfy.sh)"
                placeholder="ntfy.sh"
                value={form.ntfyHost}
                onChange={(e) => update({ ntfyHost: e.target.value })}
              />
            </div>
          )}

          {form.type === "gotify" && (
            <div className="flex flex-col gap-4">
              <Input
                label="Gotify 服务器地址 (支持带端口，例如 gotify.example.com 或 192.168.1.100:8080)"
                placeholder="例如: gotify.example.com"
                value={form.gotifyHost}
                onChange={(e) => update({ gotifyHost: e.target.value })}
              />
              <Input
                label="App Token"
                placeholder="App Token (例如 gtfya.xxxxxxxx)"
                value={form.gotifyToken}
                onChange={(e) => update({ gotifyToken: e.target.value })}
              />
              <Checkbox
                label="使用 HTTPS 安全连接 (若为本地局域网纯 HTTP 部署，请取消勾选)"
                checked={form.gotifyTls}
                onCheckedChange={(checked) =>
                  update({ gotifyTls: !!checked })
                }
              />
            </div>
          )}

          {form.type === "webhook" && (
            <Input
              label="Webhook URL (HTTP POST)"
              placeholder="https://example.com/api/webhook"
              description="指向 pushplus.plus 时会自动携带 title 与 content；其他自定义地址将以纯文本推送标题与正文（JSON 模板可使用「自定义 URL」填写 generic://host/path?template=json）"
              value={form.webhookUrl}
              onChange={(e) => update({ webhookUrl: e.target.value })}
            />
          )}

          {form.type === "pushplus" && (
            <div className="flex flex-col gap-4">
              <Input
                label="用户 Token (必填)"
                placeholder="PushPlus 个人中心获取的 token"
                value={form.pushplusToken}
                onChange={(e) => update({ pushplusToken: e.target.value })}
              />
              <Select
                label="请求方式 (Method)"
                value={form.pushplusMethod}
                onValueChange={(v) => update({ pushplusMethod: v ?? "POST" })}
                items={{
                  POST: "POST (推荐，支持完整模板)",
                  GET: "GET (URL 参数提交)",
                }}
              />
              <div>
                <Input
                  label="发送渠道 (Channel)"
                  list="pushplus-channel-list"
                  placeholder="默认 wechat"
                  description="支持英文逗号组合多渠道（如 wechat,app）"
                  value={form.pushplusChannel}
                  onChange={(e) => update({ pushplusChannel: e.target.value })}
                />
                <datalist id="pushplus-channel-list">
                  <option value="wechat">微信公众号 (默认)</option>
                  <option value="app">PushPlus 官方 App</option>
                  <option value="extension">浏览器插件</option>
                  <option value="cp">企业微信应用 (需配 option)</option>
                  <option value="webhook">第三方 Webhook (需配 option)</option>
                  <option value="mail">邮件推送</option>
                  <option value="qq">QQ 机器人</option>
                  <option value="sms">短信 (需付费积分)</option>
                  <option value="voice">电话语音 (需付费积分)</option>
                </datalist>
              </div>
              <Select
                label="消息模板 (Template)"
                value={form.pushplusTemplate}
                onValueChange={(v) =>
                  update({ pushplusTemplate: v ?? "html" })
                }
                items={{
                  markdown: "Markdown (格式化文本)",
                  html: "HTML (使用 Argus 通知模板，推荐)",
                  txt: "纯文本 (TXT)",
                  json: "JSON",
                }}
              />
              <Input
                label="群组编码 (Topic，可选)"
                placeholder="群组编码，留空则发送给自己"
                value={form.pushplusTopic}
                onChange={(e) => update({ pushplusTopic: e.target.value })}
              />
              <Input
                label="渠道配置参数 (Option，可选)"
                placeholder="企业微信 cpCode 或 Webhook 编码"
                description="使用 channel=webhook 时，需在 PushPlus 后台 Webhook 模板中包含 {title} 与 {content}"
                value={form.pushplusOption}
                onChange={(e) => update({ pushplusOption: e.target.value })}
              />
              <Input
                label="好友令牌 / 用户ID (To，可选)"
                placeholder="接收人好友令牌，多个用逗号隔开"
                value={form.pushplusTo}
                onChange={(e) => update({ pushplusTo: e.target.value })}
              />
              <Input
                label="自定义服务域名 (可选)"
                placeholder="www.pushplus.plus"
                value={form.pushplusHost}
                onChange={(e) => update({ pushplusHost: e.target.value })}
              />
            </div>
          )}

          {form.type === "custom" && (
            <Input
              label="Shoutrrr 格式完整 URL"
              placeholder="service://..."
              value={form.customUrl}
              onChange={(e) => update({ customUrl: e.target.value })}
            />
          )}
        </div>

        <div className="mt-4 flex items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            icon={<Plus size={14} />}
            onClick={handleAdd}
          >
            {editingIndex !== null ? "保存渠道修改" : "添加到通知列表"}
          </Button>
          {editingIndex !== null && (
            <Button variant="ghost" size="sm" onClick={resetForm}>
              取消修改
            </Button>
          )}
        </div>
          </div>
        )}
      </div>
    </div>
  );
}
