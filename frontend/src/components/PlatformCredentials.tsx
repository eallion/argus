import { useEffect, useState } from "react";
import { Badge, Button, Input, Select } from "@cloudflare/kumo";
import { Plus, Trash } from "@phosphor-icons/react";
import { renewalApi } from "../api";
import { toast } from "../toast";
import { SectionCard } from "./ui";

type CredItem = {
  id: number;
  name: string;
  platform: string;
  auth_key_mask: string;
  has_secret: boolean;
};

export function PlatformCredentials() {
  const [items, setItems] = useState<CredItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [platform, setPlatform] = useState("dogecloud");
  const [name, setName] = useState("");
  const [authKey, setAuthKey] = useState("");
  const [authSecret, setAuthSecret] = useState("");

  const load = async () => {
    setLoading(true);
    try {
      setItems(await renewalApi.platformCredentials());
    } catch {
      // handled centrally
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const save = async () => {
    setSaving(true);
    try {
      await renewalApi.savePlatformCredential({ name, platform, auth_key: authKey, auth_secret: authSecret });
      toast("平台凭据已保存", "success");
      setName("");
      setAuthKey("");
      setAuthSecret("");
      await load();
    } catch {
      // handled centrally
    } finally {
      setSaving(false);
    }
  };

  const remove = async (id: number) => {
    try {
      await renewalApi.deletePlatformCredential(id);
      toast("平台凭据已删除", "success");
      await load();
    } catch {
      // handled centrally
    }
  };

  return (
    <SectionCard
      title="自动续期平台凭据"
      description="仅用于识别平台自动续期能力，不会用于 DNS 解析同步；凭据保存在本机数据库。"
    >
      <div className="flex flex-wrap items-end gap-2">
        <Select
          label="平台"
          className="w-40"
          value={platform}
          onValueChange={(v) => setPlatform(v ?? "dogecloud")}
          items={[
            { value: "dogecloud", label: "多吉云 DogeCloud" },
            { value: "cloudflare", label: "Cloudflare" },
            { value: "aliyun_esa", label: "阿里云 ESA" },
          ]}
        />
        <Input label="名称" className="min-w-32 flex-1" placeholder="备注名称（可选）" value={name} onChange={(e) => setName(e.target.value)} />
        <Input label="API Key" className="min-w-40 flex-1" placeholder="AccessKey / API Token" value={authKey} onChange={(e) => setAuthKey(e.target.value)} />
        <Input label="Secret" className="min-w-40 flex-1" placeholder="SecretKey（如需要）" value={authSecret} onChange={(e) => setAuthSecret(e.target.value)} />
        <Button type="button" variant="secondary" icon={<Plus size={14} />} loading={saving} onClick={() => void save()}>添加</Button>
      </div>
      <div className="mt-3 flex flex-col gap-2">
        {items.length === 0 && !loading && (
          <p className="text-xs text-kumo-subtle">暂无平台凭据。DogeCloud 需在此添加凭据后才能通过 API 精确识别“证书无忧”。</p>
        )}
        {items.map((item) => (
          <div key={item.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-kumo-line px-3 py-2">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="font-semibold text-kumo-strong">{item.name}</span>
              <Badge variant="purple">{item.platform}</Badge>
              <span className="font-mono text-kumo-subtle">{item.auth_key_mask}</span>
            </div>
            <Button type="button" variant="secondary-destructive" size="sm" icon={<Trash size={13} />} onClick={() => void remove(item.id)}>删除</Button>
          </div>
        ))}
      </div>
    </SectionCard>
  );
}
