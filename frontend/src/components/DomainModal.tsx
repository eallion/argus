import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import {
  Badge,
  Button,
  Checkbox,
  Input,
  Select,
} from "@cloudflare/kumo";
import { Plus, ShieldCheck, Trash } from "@phosphor-icons/react";
import type { Domain, HostNodeForm } from "../types";
import { domainsApi } from "../api";
import { toast } from "../toast";
import { isApexDomain } from "../utils";
import { Modal, ModalFooter } from "./ui";

interface DomainModalProps {
  open: boolean;
  domain: Domain | null;
  onClose: () => void;
  onSaved: () => Promise<void> | void;
  onReloadDNS?: () => Promise<void> | void;
  onDelete?: () => void | Promise<void>;
  onSwitchBatch: () => void;
  onSwitchApi: () => void;
}

export function DomainModal({
  open,
  domain,
  onClose,
  onSaved,
  onReloadDNS,
  onDelete,
  onSwitchBatch,
  onSwitchApi,
}: DomainModalProps) {
  const [host, setHost] = useState("");
  const [port, setPort] = useState("443");
  const [cronSpec, setCronSpec] = useState("");
  const [isPinned, setIsPinned] = useState(false);
  const [notifyDisabled, setNotifyDisabled] = useState(false);
  const [checkSSL, setCheckSSL] = useState(true);
  const [checkDomain, setCheckDomain] = useState(false);
  const [noCheck, setNoCheck] = useState(false);
  const [platformName, setPlatformName] = useState("");
  const [platformManual, setPlatformManual] = useState(false);
  const [multiHost, setMultiHost] = useState(false);
  const [nodes, setNodes] = useState<HostNodeForm[]>([]);
  const [nodeType, setNodeType] = useState("A");
  const [nodeValue, setNodeValue] = useState("");
  const [nodeAlias, setNodeAlias] = useState("");
  const [saving, setSaving] = useState(false);
  const [blacklisting, setBlacklisting] = useState(false);
  const valueRef = useRef<HTMLInputElement | null>(null);
  const aliasRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!open) return;
    if (domain) {
      setHost(domain.host);
      setPort(domain.port || "443");
      setCronSpec(domain.cron_spec || "");
      setIsPinned(!!domain.is_pinned);
      setNotifyDisabled(!!domain.notify_disabled);
      const ssl = domain.check_ssl !== false;
      const effectiveCheckDomain =
        domain.check_domain && isApexDomain(domain.host);
      setCheckSSL(ssl);
      setCheckDomain(effectiveCheckDomain);
      setNoCheck(!ssl && !effectiveCheckDomain);
      setPlatformName(domain.platform_name || "");
      setPlatformManual(!!domain.platform_manual);
      setMultiHost(!!domain.multi_host);

      const parsedNodes: HostNodeForm[] = [];
      if (domain.hosts_list) {
        try {
          const parsed = JSON.parse(domain.hosts_list);
          if (Array.isArray(parsed)) {
            parsed.forEach((p: any) => {
              const value = p.value || p.address || "";
              if (value) {
                parsedNodes.push({
                  type: (p.type || "A").toUpperCase(),
                  value,
                  alias: p.alias || "",
                });
              }
            });
          }
        } catch {
          const lines = domain.hosts_list.split("\n");
          for (let line of lines) {
            line = line.trim();
            if (!line) continue;
            let alias = "";
            if (line.includes("#")) {
              const parts = line.split("#");
              line = parts[0].trim();
              alias = parts[1].trim();
            } else if (line.includes("//")) {
              const parts = line.split("//");
              line = parts[0].trim();
              alias = parts[1].trim();
            }
            let type = "A";
            const parts = line.split(/\s+/);
            if (
              parts.length >= 2 &&
              ["A", "AAAA", "CNAME"].includes(parts[0].toUpperCase())
            ) {
              type = parts[0].toUpperCase();
              line = parts[1].trim();
            }
            if (line) parsedNodes.push({ type, value: line, alias });
          }
        }
      }
      setNodes(parsedNodes);
    } else {
      setHost("");
      setPort("443");
      setCronSpec("");
      setIsPinned(false);
      setNotifyDisabled(false);
      setCheckSSL(true);
      setCheckDomain(false);
      setNoCheck(false);
      setPlatformName("");
      setPlatformManual(false);
      setMultiHost(false);
      setNodes([]);
    }
    setNodeType("A");
    setNodeValue("");
    setNodeAlias("");
  }, [open, domain]);

  const handleHostChange = (value: string) => {
    setHost(value);
    if (!noCheck) setCheckDomain(isApexDomain(value));
  };

  const handleCheckSSLChange = (checked: boolean) => {
    setCheckSSL(checked);
    if (checked) {
      setNoCheck(false);
    } else {
      setMultiHost(false);
      if (!checkDomain) setNoCheck(true);
    }
  };

  const handleCheckDomainChange = (checked: boolean) => {
    setCheckDomain(checked);
    if (checked) {
      setNoCheck(false);
    } else if (!checkSSL) {
      setNoCheck(true);
    }
  };

  const handleNoCheckChange = (checked: boolean) => {
    setNoCheck(checked);
    if (checked) {
      setCheckSSL(false);
      setCheckDomain(false);
      setMultiHost(false);
    } else {
      setCheckSSL(true);
      setCheckDomain(isApexDomain(host));
    }
  };

  const addNode = () => {
    const type = nodeType;
    const value = nodeValue.trim();
    const alias = nodeAlias.trim();
    if (!value) {
      toast("请输入解析值（IP 或主机名）", "error");
      valueRef.current?.focus();
      return;
    }
    if (type === "A") {
      const ipPart = value.split(":")[0];
      const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
      if (!ipv4Regex.test(ipPart)) {
        toast("A 记录解析值应为有效的 IPv4 地址（如 1.1.1.1）", "error");
        valueRef.current?.focus();
        return;
      }
    } else if (type === "CNAME") {
      if (!value.includes(".") || value.includes(" ")) {
        toast("CNAME 记录解析值应为有效的主机域名（如 cdn.example.com）", "error");
        valueRef.current?.focus();
        return;
      }
    }
    const exists = nodes.some(
      (n) =>
        n.value.toLowerCase() === value.toLowerCase() && n.type === type,
    );
    if (exists) {
      toast("该解析类型的节点已存在，无需重复添加", "error");
      return;
    }
    setNodes((prev) => [...prev, { type, value, alias }]);
    setNodeValue("");
    setNodeAlias("");
    valueRef.current?.focus();
  };

  const isApexHost = isApexDomain(host);

  const handleAddToBlacklist = async () => {
    if (!domain) return;
    setBlacklisting(true);
    try {
      const res = await domainsApi.addBlacklist(domain.id);
      toast(res.message || `已将 ${domain.host} 加入黑名单`, "success");
      await onReloadDNS?.();
    } catch {
      // handled centrally
    } finally {
      setBlacklisting(false);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (platformManual && !platformName.trim()) {
      toast("手动指定平台时，平台名称不能为空", "warning");
      return;
    }
    if (checkSSL && multiHost && nodes.length === 0) {
      toast("已启用多主机模式，请至少添加一个探测节点", "error");
      return;
    }
    const payload = {
      host: host.trim(),
      port: port.trim() || "443",
      check_ssl: checkSSL,
      check_domain: isApexHost && checkDomain,
      multi_host: checkSSL && multiHost,
      hosts_list: checkSSL && multiHost ? JSON.stringify(nodes) : "",
      is_pinned: isPinned,
      notify_disabled: notifyDisabled,
      cron_spec: cronSpec.trim(),
      platform_name: platformManual ? platformName.trim() : "",
      platform_manual: platformManual,
    };
    setSaving(true);
    try {
      if (domain) {
        await domainsApi.update(domain.id, payload);
        toast(`已更新目标 ${payload.host}`, "success");
      } else {
        await domainsApi.add(payload);
        toast(`已添加目标 ${payload.host}，正在执行首次检测`, "success");
      }
      onClose();
      await onSaved();
    } catch {
      // handled centrally
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={domain ? "编辑目标" : "添加目标"}
      className="max-w-xl"
    >
      <form id="domain-form" onSubmit={handleSubmit} className="flex flex-col gap-4">
        <Input
          label="域名或主机名 (FQDN)"
          placeholder="例如: example.com 或 www.example.com"
          description="输入根域名会自动勾选域名到期检测（www 域名默认不查询）"
          value={host}
          onChange={(e) => handleHostChange(e.target.value)}
          required
        />

        {checkSSL && (
          <Input
            label="TLS 端口"
            placeholder="443"
            value={port}
            onChange={(e) => setPort(e.target.value)}
          />
        )}

        <div className="rounded-lg border border-kumo-line bg-kumo-recessed p-3">
          <Checkbox
            label="锁定平台（手动指定，不再自动识别）"
            checked={platformManual}
            onCheckedChange={(v) => setPlatformManual(!!v)}
          />
          <Input
            label="平台名称"
            placeholder="例如：Cloudflare、阿里云、内网"
            description="不勾选时随巡检自动识别：CNAME → 托管/CDN 品牌；IP → ASN 厂商；实际权威 NS 优先于同步配置中的解析商；内网 IP（含 Tailscale/CGNAT 100.64.0.0/10）标记为内网；家宽或未知厂商标记为其他。勾选并填写后锁定，不再被自动识别覆盖；取消勾选恢复自动识别。"
            value={platformName}
            disabled={!platformManual}
            onChange={(e) => setPlatformName(e.target.value)}
          />
        </div>

        <Input
          label="独立巡检任务计划 (可选)"
          placeholder="例如：12h、1d、0 */6 * * *（留空则跟随主域名或系统默认随机打散）"
          description="支持自然语言周期（如 12h, 1d, 3d）或标准 5 位 Cron 表达式。单独设置后将按指定周期独立发起巡检。"
          value={cronSpec}
          onChange={(e) => setCronSpec(e.target.value)}
        />

        <div>
          <Checkbox
            label="置顶此监控目标"
            checked={isPinned}
            onCheckedChange={(v) => setIsPinned(!!v)}
          />
          <p className="mt-1 pl-6 text-xs text-kumo-subtle">
            置顶后常驻列表顶端。根域名与 www 域名默认勾选置顶，可随时取消。
          </p>
        </div>

        <div>
          <Checkbox
            label="关闭此目标的告警通知"
            checked={notifyDisabled}
            onCheckedChange={(v) => setNotifyDisabled(!!v)}
          />
          <p className="mt-1 pl-6 text-xs text-kumo-subtle">
            开启后此域名进入免打扰模式，证书或域名发生临期、过期或错误时均不发送告警推送。
          </p>
        </div>

        <div>
          <Checkbox
            label="不检查（仅记录目标）"
            checked={noCheck}
            onCheckedChange={(v) => handleNoCheckChange(!!v)}
          />
          <p className="mt-1 pl-6 text-xs text-kumo-subtle">
            适用于 SMTP、DDNS 等只需保留记录、不做证书或域名到期巡检的目标。
          </p>
        </div>

        <div>
          <Checkbox
            label="检查 SSL 证书"
            checked={checkSSL}
            onCheckedChange={(v) => handleCheckSSLChange(!!v)}
          />
          <p className="mt-1 pl-6 text-xs text-kumo-subtle">
            监控网站或服务的 HTTPS 证书状态。若根域名无业务或无解析，可取消勾选以仅监控域名过期时间。
          </p>
        </div>

        <div>
          <Checkbox
            label="检查域名过期"
            checked={isApexHost && checkDomain}
            disabled={noCheck || !isApexHost}
            onCheckedChange={(v) => handleCheckDomainChange(!!v)}
          />
          <p className="mt-1 pl-6 text-xs text-kumo-subtle">
            {isApexHost
              ? "基于 RDAP 协议查询域名注册到期时间。仅根域名（Apex Domain）支持该功能。"
              : "仅根域名（Apex Domain）支持域名过期巡检，当前目标为子域名或 www 域名，不可开启。"}
          </p>
        </div>

        {checkSSL && (
          <>
            <div>
              <Checkbox
                label="启用多主机模式"
                checked={multiHost}
                onCheckedChange={(v) => setMultiHost(!!v)}
              />
              <p className="mt-1 pl-6 text-xs text-kumo-subtle">
                针对分区解析 / 独立证书多节点（如境内外不同 CDN、多机房独立部署等场景），系统直连各节点以当前域名 SNI 握手分别检测。
              </p>
            </div>

            {multiHost && (
              <div className="rounded-lg border border-kumo-line bg-kumo-recessed p-3">
                <div className="mb-2 text-xs font-semibold text-kumo-strong">
                  多主机探测节点列表
                </div>
                <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                  <Select
                    aria-label="解析类型"
                    size="sm"
                    value={nodeType}
                    onValueChange={(v) => setNodeType(v ?? "A")}
                    items={{
                      A: "A (IPv4)",
                      AAAA: "AAAA (IPv6)",
                      CNAME: "CNAME (别名)",
                    }}
                    className="w-full sm:w-32"
                  />
                  <Input
                    ref={valueRef}
                    aria-label="解析值"
                    size="sm"
                    placeholder="解析值 (如 1.1.1.1 或 cdn.example.com)"
                    value={nodeValue}
                    onChange={(e) => setNodeValue(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        addNode();
                      }
                    }}
                    className="flex-1"
                  />
                  <Input
                    ref={aliasRef}
                    aria-label="备注"
                    size="sm"
                    placeholder="备注 (可选)"
                    value={nodeAlias}
                    onChange={(e) => setNodeAlias(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        addNode();
                      }
                    }}
                    className="w-full sm:w-36"
                  />
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    icon={<Plus size={14} />}
                    onClick={addNode}
                  >
                    添加
                  </Button>
                </div>

                <div className="mt-2.5 flex flex-col gap-1.5">
                  {nodes.length === 0 ? (
                    <div className="rounded-md border border-dashed border-kumo-line px-3 py-2.5 text-center text-xs text-kumo-subtle">
                      暂无探测节点，请在上方选择类型并输入解析值后点击“添加”
                    </div>
                  ) : (
                    nodes.map((n, idx) => (
                      <div
                        key={`${n.type}-${n.value}-${idx}`}
                        className="flex items-center justify-between gap-2 rounded-md border border-kumo-hairline bg-kumo-base px-2.5 py-1.5"
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <Badge variant="purple">{n.type}</Badge>
                          <span
                            className="truncate font-mono text-xs text-kumo-default"
                            title={n.value}
                          >
                            {n.value}
                          </span>
                          {n.alias && (
                            <span className="truncate text-xs text-kumo-subtle">
                              ({n.alias})
                            </span>
                          )}
                        </div>
                        <Button
                          type="button"
                          variant="ghost"
                          size="xs"
                          shape="square"
                          icon={<Trash size={13} />}
                          aria-label="删除该节点"
                          className="text-kumo-danger"
                          onClick={() =>
                            setNodes((prev) =>
                              prev.filter((_, i) => i !== idx),
                            )
                          }
                        />
                      </div>
                    ))
                  )}
                </div>
                <p className="mt-2 text-xs text-kumo-subtle">
                  按 类型 + 解析值 逐行添加探测节点，保存后将以当前域名 SNI 分别直连各节点检测证书状态。
                </p>
              </div>
            )}
          </>
        )}

        <ModalFooter className="-mx-5 -mb-5 mt-1">
          <div className="flex flex-wrap items-center gap-2">
            {domain && onDelete && (
              <Button
                type="button"
                variant="destructive"
                size="sm"
                icon={<Trash size={14} />}
                onClick={() => void onDelete()}
              >
                删除目标
              </Button>
            )}
            {domain && (
              <Button
                type="button"
                variant="secondary"
                size="sm"
                icon={<ShieldCheck size={14} />}
                loading={blacklisting}
                onClick={() => void handleAddToBlacklist()}
                title="将当前目标加入其主域名的 DNS 同步黑名单"
              >
                加入黑名单
              </Button>
            )}
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={onSwitchBatch}
            >
              切换为批量导入
            </Button>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={onSwitchApi}
            >
              切换为 API 导入
            </Button>
          </div>
          <div className="flex items-center gap-2">
            <Button type="button" variant="secondary" size="sm" onClick={onClose}>
              取消
            </Button>
            <Button type="submit" variant="primary" size="sm" loading={saving}>
              保存
            </Button>
          </div>
        </ModalFooter>
      </form>
    </Modal>
  );
}
