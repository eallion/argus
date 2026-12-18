import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { Button, Input } from "@cloudflare/kumo";
import { Copy, Warning } from "@phosphor-icons/react";
import { authApi } from "../api";
import { toast } from "../toast";
import { Modal, ModalFooter } from "./ui";

export interface ConfirmOptions {
  title?: string;
  message: string;
  okText?: string;
  cancelText?: string;
  danger?: boolean;
}

export function ConfirmModal({
  options,
  onResolve,
}: {
  options: ConfirmOptions | null;
  onResolve: (ok: boolean) => void;
}) {
  const danger = options?.danger !== false;
  return (
    <Modal
      open={!!options}
      onClose={() => onResolve(false)}
      title={options?.title || "操作确认"}
      className="max-w-md"
      hideClose
      role="alertdialog"
      footer={
        <>
          <Button
            type="button"
            variant="secondary"
            onClick={() => onResolve(false)}
          >
            {options?.cancelText || "取消"}
          </Button>
          <Button
            type="button"
            variant={danger ? "destructive" : "primary"}
            onClick={() => onResolve(true)}
          >
            {options?.okText || "确定"}
          </Button>
        </>
      }
    >
      <div className="flex items-start gap-3">
        <div
          className={`flex size-9 shrink-0 items-center justify-center rounded-full ${
            danger
              ? "bg-kumo-danger-tint text-kumo-danger"
              : "bg-kumo-info-tint text-kumo-info"
          }`}
        >
          <Warning size={19} weight="fill" />
        </div>
        <p className="pt-1 text-sm leading-relaxed text-kumo-default">
          {options?.message}
        </p>
      </div>
    </Modal>
  );
}

export function InputPromptModal({
  open,
  title,
  message,
  placeholder,
  inputType = "password",
  onClose,
  onSubmit,
}: {
  open: boolean;
  title: string;
  message: string;
  placeholder?: string;
  inputType?: string;
  onClose: () => void;
  onSubmit: (value: string) => Promise<boolean>;
}) {
  const [value, setValue] = useState("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (open) setValue("");
  }, [open]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setLoading(true);
    try {
      const ok = await onSubmit(value);
      if (ok) onClose();
    } finally {
      setLoading(false);
    }
  };

  return (
    <Modal open={open} onClose={onClose} title={title} className="max-w-md">
      <form onSubmit={handleSubmit} className="flex flex-col gap-4">
        <p className="text-sm leading-relaxed text-kumo-default">{message}</p>
        <Input
          type={inputType}
          placeholder={placeholder || "请输入内容"}
          value={value}
          onChange={(e) => setValue(e.target.value)}
          autoFocus
          required
        />
        <ModalFooter className="-mx-5 -mb-5 mt-1">
          <Button type="button" variant="secondary" onClick={onClose}>
            取消
          </Button>
          <Button type="submit" variant="primary" loading={loading}>
            确定
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

export function PasswordModal({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const [oldPassword, setOldPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (open) {
      setOldPassword("");
      setNewPassword("");
      setConfirm("");
    }
  }, [open]);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (newPassword !== confirm) {
      toast("两次输入的新密码不一致", "error");
      return;
    }
    setSaving(true);
    try {
      await authApi.updatePassword(oldPassword, newPassword);
      toast("密码已成功修改", "success");
      onClose();
    } catch {
      // handled centrally
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal open={open} onClose={onClose} title="修改管理员密码" className="max-w-md">
      <form onSubmit={handleSubmit} className="flex flex-col gap-4">
        <Input
          label="当前旧密码"
          type="password"
          placeholder="请输入旧密码"
          value={oldPassword}
          onChange={(e) => setOldPassword(e.target.value)}
          required
        />
        <Input
          label="新密码"
          type="password"
          placeholder="至少 6 位新密码"
          minLength={6}
          value={newPassword}
          onChange={(e) => setNewPassword(e.target.value)}
          required
        />
        <Input
          label="确认新密码"
          type="password"
          placeholder="再次输入新密码"
          minLength={6}
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          required
        />
        <ModalFooter className="-mx-5 -mb-5 mt-1">
          <Button type="button" variant="secondary" onClick={onClose}>
            取消
          </Button>
          <Button type="submit" variant="primary" loading={saving}>
            确认修改
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

export function TotpSetupModal({
  open,
  onClose,
  onEnabled,
}: {
  open: boolean;
  onClose: () => void;
  onEnabled: () => Promise<void> | void;
}) {
  const [secret, setSecret] = useState("");
  const [loadingSecret, setLoadingSecret] = useState(false);
  const [code, setCode] = useState("");
  const [saving, setSaving] = useState(false);
  const requestSeq = useRef(0);

  useEffect(() => {
    if (!open) return;
    const seq = ++requestSeq.current;
    setSecret("");
    setCode("");
    setLoadingSecret(true);
    authApi
      .setup2FA()
      .then((res) => {
        if (seq === requestSeq.current) setSecret(res.secret || "");
      })
      .catch(() => {
        if (seq === requestSeq.current) setSecret("");
      })
      .finally(() => {
        if (seq === requestSeq.current) setLoadingSecret(false);
      });
  }, [open]);

  const copySecret = async () => {
    if (!secret) return;
    try {
      await navigator.clipboard.writeText(secret);
      toast("密钥已复制到剪贴板", "info");
    } catch {
      toast("复制失败，请手动选中复制", "error");
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      await authApi.enable2FA(secret, code.trim());
      toast("2FA 两步验证已成功开启", "success");
      onClose();
      await onEnabled();
    } catch {
      // handled centrally
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal open={open} onClose={onClose} title="两步验证" className="max-w-md">
      <div className="flex flex-col gap-4">
        <p className="text-xs leading-relaxed text-kumo-subtle">
          请在 Bitwarden、1Password 或手机身份验证器中手动添加以下密钥：
        </p>
        <div className="flex items-center justify-between gap-2 rounded-lg border border-kumo-line bg-kumo-recessed px-3 py-2.5">
          {loadingSecret ? (
            <span className="text-xs text-kumo-subtle">正在生成密钥...</span>
          ) : (
            <code className="break-all font-mono text-sm font-semibold text-kumo-strong">
              {secret}
            </code>
          )}
          <Button
            type="button"
            variant="secondary"
            size="sm"
            icon={<Copy size={14} />}
            disabled={!secret}
            onClick={() => void copySecret()}
          >
            复制
          </Button>
        </div>
        <form onSubmit={handleSubmit} className="flex flex-col gap-4">
          <Input
            label="请输入 App 生成的 6 位验证码以确认激活"
            placeholder="123456"
            maxLength={6}
            inputMode="numeric"
            value={code}
            onChange={(e) =>
              setCode(e.target.value.replace(/\D/g, "").slice(0, 6))
            }
            required
          />
          <ModalFooter className="-mx-5 -mb-5 mt-1">
            <Button type="button" variant="secondary" onClick={onClose}>
              取消
            </Button>
            <Button
              type="submit"
              variant="primary"
              loading={saving}
              disabled={!secret}
            >
              立即启用 2FA
            </Button>
          </ModalFooter>
        </form>
      </div>
    </Modal>
  );
}
