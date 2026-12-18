import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { Button, Input, Link } from "@cloudflare/kumo";
import {
  CheckCircle,
  Fingerprint,
  ShieldCheck,
  ShieldWarning,
} from "@phosphor-icons/react";
import { ApiError, authApi } from "../api";
import type { AuthStatus } from "../types";
import { toast } from "../toast";
import { base64UrlToBuffer, bufferToBase64Url } from "../utils";

interface AuthScreenProps {
  status: AuthStatus;
  onRefresh: () => Promise<void>;
  turnstilePassed: boolean;
  onTurnstilePassed: () => void;
}

function BrandMark({ variant }: { variant: "setup" | "login" }) {
  return (
    <div className="mx-auto mb-4 flex size-14 items-center justify-center rounded-2xl bg-kumo-brand text-white shadow-lg ring-1 ring-kumo-line">
      {variant === "setup" ? (
        <ShieldCheck size={30} weight="duotone" />
      ) : (
        <ShieldWarning size={30} weight="duotone" />
      )}
    </div>
  );
}

function AuthFooter({ status }: { status: AuthStatus }) {
  if (!status.icp && !status.mps) return null;
  const digits = (status.mps || "").replace(/\D/g, "");
  const mpsUrl = digits
    ? `http://www.beian.gov.cn/portal/registerSystemInfo?recordcode=${digits}`
    : "http://www.beian.gov.cn/";
  return (
    <footer className="mt-5 flex flex-wrap items-center justify-center gap-x-4 gap-y-1 text-xs text-kumo-subtle">
      {status.icp && (
        <Link
          href="https://beian.miit.gov.cn/"
          target="_blank"
          rel="noopener noreferrer"
          variant="inline"
        >
          {status.icp}
        </Link>
      )}
      {status.mps && (
        <Link
          href={mpsUrl}
          target="_blank"
          rel="noopener noreferrer"
          variant="inline"
          className="inline-flex items-center gap-1"
        >
          <ShieldCheck size={13} />
          <span>{status.mps}</span>
        </Link>
      )}
    </footer>
  );
}

export function AuthScreen({
  status,
  onRefresh,
  turnstilePassed,
  onTurnstilePassed,
}: AuthScreenProps) {
  if (!status.has_admin) {
    return <SetupView status={status} onRefresh={onRefresh} />;
  }
  return (
    <LoginView
      status={status}
      onRefresh={onRefresh}
      turnstilePassed={turnstilePassed}
      onTurnstilePassed={onTurnstilePassed}
    />
  );
}

function SetupView({
  status,
  onRefresh,
}: {
  status: AuthStatus;
  onRefresh: () => Promise<void>;
}) {
  const [username, setUsername] = useState("");
  const [passwordValue, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (passwordValue !== confirm) {
      toast("两次输入的密码不一致", "error");
      return;
    }
    setLoading(true);
    try {
      await authApi.setup(username.trim(), passwordValue);
      toast("管理员初始化成功", "success");
      await onRefresh();
    } catch {
      // handled centrally
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-kumo-canvas px-4 py-10">
      <div className="w-full max-w-md rounded-2xl border border-kumo-line bg-kumo-base p-7 shadow-xl">
        <div className="mb-6 text-center">
          <BrandMark variant="setup" />
          <h1 className="text-xl font-semibold text-kumo-strong">
            初始化 Argus 管理员
          </h1>
          <p className="mt-1.5 text-sm text-kumo-subtle">
            首次运行检测。请设置系统唯一的超级管理员账号与密码。
          </p>
        </div>
        <form onSubmit={handleSubmit} className="flex flex-col gap-4">
          <Input
            label="管理员用户名"
            placeholder="例如: admin"
            autoComplete="username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            required
          />
          <Input
            label="登录密码"
            type="password"
            placeholder="至少 6 位安全密码"
            autoComplete="new-password"
            minLength={6}
            value={passwordValue}
            onChange={(e) => setPassword(e.target.value)}
            required
          />
          <Input
            label="确认密码"
            type="password"
            placeholder="再次输入密码"
            autoComplete="new-password"
            minLength={6}
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            required
          />
          <Button
            type="submit"
            variant="primary"
            loading={loading}
            className="mt-1 w-full justify-center"
          >
            创建账号并进入控制台
          </Button>
        </form>
      </div>
      <AuthFooter status={status} />
    </div>
  );
}

function LoginView({
  status,
  onRefresh,
  turnstilePassed,
  onTurnstilePassed,
}: {
  status: AuthStatus;
  onRefresh: () => Promise<void>;
  turnstilePassed: boolean;
  onTurnstilePassed: () => void;
}) {
  const [username, setUsername] = useState("");
  const [passwordValue, setPassword] = useState("");
  const [need2FA, setNeed2FA] = useState(false);
  const [tempToken, setTempToken] = useState("");
  const [code, setCode] = useState("");
  const [loading, setLoading] = useState(false);
  const [passkeyLoading, setPasskeyLoading] = useState(false);
  const [turnstileToken, setTurnstileToken] = useState("");
  const containerRef = useRef<HTMLDivElement | null>(null);
  const widgetIdRef = useRef<string | null>(null);

  const showTurnstile =
    status.turnstile_enabled && !!status.turnstile_site_key;

  useEffect(() => {
    if (!showTurnstile || turnstilePassed) return;
    let cancelled = false;

    const renderWidget = () => {
      if (cancelled || !window.turnstile || !containerRef.current) return;
      if (widgetIdRef.current && window.turnstile.remove) {
        try {
          window.turnstile.remove(widgetIdRef.current);
        } catch {
          // ignore
        }
      }
      containerRef.current.innerHTML = "";
      const dark =
        document.documentElement.getAttribute("data-mode") === "dark";
      widgetIdRef.current = window.turnstile.render(containerRef.current, {
        sitekey: status.turnstile_site_key,
        theme: dark ? "dark" : "light",
        callback: (token) => setTurnstileToken(token),
        "expired-callback": () => setTurnstileToken(""),
        "error-callback": () => setTurnstileToken(""),
      });
    };

    if (!window.turnstile) {
      const existing = document.querySelector<HTMLScriptElement>(
        'script[data-argus-turnstile="true"]',
      );
      if (existing) {
        if (window.turnstile) {
          renderWidget();
        } else {
          existing.addEventListener("load", renderWidget);
        }
      } else {
        const script = document.createElement("script");
        script.src =
          "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
        script.async = true;
        script.defer = true;
        script.dataset.argusTurnstile = "true";
        script.onload = renderWidget;
        document.head.appendChild(script);
      }
    } else {
      renderWidget();
    }

    return () => {
      cancelled = true;
      if (widgetIdRef.current && window.turnstile?.remove) {
        try {
          window.turnstile.remove(widgetIdRef.current);
        } catch {
          // ignore
        }
      }
      widgetIdRef.current = null;
    };
  }, [showTurnstile, turnstilePassed, status.turnstile_site_key]);

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setLoading(true);
    try {
      const res = await authApi.login(
        username.trim(),
        passwordValue,
        turnstileToken,
      );
      if (res.need_2fa) {
        setTempToken(res.temp_token || "");
        setNeed2FA(true);
        setCode("");
        toast("请输入 2FA 动态口令", "info");
        return;
      }
      toast("登录成功", "success");
      await onRefresh();
    } catch (err) {
      if (err instanceof ApiError && err.data?.turnstile_passed) {
        onTurnstilePassed();
      }
    } finally {
      setLoading(false);
    }
  };

  const handle2FA = async (e: FormEvent) => {
    e.preventDefault();
    setLoading(true);
    try {
      await authApi.verify2FA(tempToken, code.trim());
      toast("2FA 验证成功，已登录", "success");
      await onRefresh();
    } catch {
      // handled centrally
    } finally {
      setLoading(false);
    }
  };

  const handlePasskeyLogin = async () => {
    setPasskeyLoading(true);
    try {
      const options = await authApi.passkeyLoginStart();
      if (!options?.publicKey) throw new Error("无效的 Passkey 登录参数");
      options.publicKey.challenge = base64UrlToBuffer(options.publicKey.challenge);
      if (options.publicKey.allowCredentials) {
        options.publicKey.allowCredentials.forEach((cred: any) => {
          cred.id = base64UrlToBuffer(cred.id);
        });
      }
      const assertion = (await navigator.credentials.get({
        publicKey: options.publicKey,
      })) as PublicKeyCredential | null;
      if (!assertion) return;
      const response = assertion.response as AuthenticatorAssertionResponse;
      await authApi.passkeyLoginFinish({
        id: assertion.id,
        rawId: bufferToBase64Url(assertion.rawId),
        type: assertion.type,
        response: {
          authenticatorData: bufferToBase64Url(response.authenticatorData),
          clientDataJSON: bufferToBase64Url(response.clientDataJSON),
          signature: bufferToBase64Url(response.signature),
          userHandle: response.userHandle
            ? bufferToBase64Url(response.userHandle)
            : null,
        },
      });
      toast("Passkey 快捷登录成功", "success");
      await onRefresh();
    } catch (err: any) {
      if (err?.name !== "NotAllowedError") {
        toast(err?.message || "Passkey 登录失败", "error");
      }
    } finally {
      setPasskeyLoading(false);
    }
  };

  const handlePasskeyButton = () => {
    void handlePasskeyLogin();
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-kumo-canvas px-4 py-10">
      <div className="w-full max-w-md rounded-2xl border border-kumo-line bg-kumo-base p-7 shadow-xl">
        <div className="mb-6 text-center">
          <BrandMark variant="login" />
          <h1 className="text-xl font-semibold text-kumo-strong">
            登录 Argus 控制台
          </h1>
          <p className="mt-1.5 text-sm text-kumo-subtle">
            请输入管理员凭证以访问管理面板
          </p>
        </div>

        {!need2FA ? (
          <>
            <form onSubmit={handleLogin} className="flex flex-col gap-4">
              <Input
                label="用户名"
                placeholder="管理员用户名"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
              <Input
                label="密码"
                type="password"
                placeholder="请输入密码"
                autoComplete="current-password"
                value={passwordValue}
                onChange={(e) => setPassword(e.target.value)}
                required
              />

              {showTurnstile && (
                <div className="rounded-lg border border-kumo-line bg-kumo-recessed p-3">
                  {turnstilePassed ? (
                    <div className="flex items-center justify-center gap-1.5 py-1 text-sm font-medium text-kumo-success">
                      <CheckCircle size={17} weight="fill" />
                      <span>人机验证已通过</span>
                    </div>
                  ) : (
                    <div className="flex justify-center">
                      <div ref={containerRef} />
                    </div>
                  )}
                </div>
              )}

              <Button
                type="submit"
                variant="primary"
                loading={loading}
                className="mt-1 w-full justify-center"
              >
                立即登录
              </Button>
            </form>

            <div className="my-5 flex items-center gap-3">
              <div className="h-px flex-1 bg-kumo-hairline" />
              <span className="text-xs text-kumo-subtle">或</span>
              <div className="h-px flex-1 bg-kumo-hairline" />
            </div>

            <Button
              type="button"
              variant="secondary"
              loading={passkeyLoading}
              icon={<Fingerprint size={17} />}
              onClick={handlePasskeyButton}
              className="w-full justify-center"
            >
              使用 Passkey 快捷登录 (Bitwarden / 指纹)
            </Button>
          </>
        ) : (
          <form onSubmit={handle2FA} className="flex flex-col gap-4">
            <Input
              label="身份验证器 6 位动态口令"
              placeholder="例如: 123456"
              maxLength={6}
              inputMode="numeric"
              autoComplete="one-time-code"
              description="请输入 Bitwarden、Google Authenticator 等 App 生成的动态验证码"
              value={code}
              onChange={(e) =>
                setCode(e.target.value.replace(/\D/g, "").slice(0, 6))
              }
              required
            />
            <Button
              type="submit"
              variant="primary"
              loading={loading}
              className="w-full justify-center"
            >
              验证并登录
            </Button>
            <Button
              type="button"
              variant="secondary"
              onClick={() => setNeed2FA(false)}
              className="w-full justify-center"
            >
              返回密码登录
            </Button>
          </form>
        )}
      </div>
      <AuthFooter status={status} />
    </div>
  );
}
