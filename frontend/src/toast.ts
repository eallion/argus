import { createKumoToastManager } from "@cloudflare/kumo";

export const toastManager = createKumoToastManager();

export type ToastVariant = "success" | "error" | "warning" | "info" | "default";

export function toast(message: string, variant: ToastVariant = "info"): void {
  toastManager.add({
    title: message,
    variant,
  });
}
