import type { ReactNode } from "react";
import { Dialog } from "@cloudflare/kumo/primitives/dialog";
import { Button, cn } from "@cloudflare/kumo";
import { X } from "@phosphor-icons/react";

interface ModalProps {
  open: boolean;
  onClose: () => void;
  title?: ReactNode;
  titleExtra?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
  footer?: ReactNode;
  hideClose?: boolean;
  role?: "dialog" | "alertdialog";
  allowBackdropDismiss?: boolean;
}

export function Modal({
  open,
  onClose,
  title,
  titleExtra,
  children,
  className,
  bodyClassName,
  footer,
  hideClose,
  role = "dialog",
  allowBackdropDismiss = false,
}: ModalProps) {
  return (
    <Dialog.Root
      open={open}
      disablePointerDismissal={!allowBackdropDismiss}
      onOpenChange={(next) => {
        if (!next) onClose();
      }}
    >
      <Dialog.Portal>
        <Dialog.Backdrop className="fixed inset-0 z-50 bg-kumo-contrast/40 backdrop-blur-[2px]" />
        <Dialog.Popup
          role={role}
          className={cn(
            "fixed left-1/2 top-1/2 z-50 flex max-h-[90vh] w-[calc(100vw-2rem)] max-w-2xl -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-xl bg-kumo-base text-kumo-default shadow-2xl ring-1 ring-kumo-line outline-none",
            className,
          )}
        >
          {title !== undefined && (
            <div className="flex shrink-0 items-center justify-between gap-3 border-b border-kumo-hairline px-5 py-3.5">
              <div className="flex min-w-0 items-center gap-2.5">
                <Dialog.Title className="truncate text-base font-semibold text-kumo-strong">
                  {title}
                </Dialog.Title>
                {titleExtra}
              </div>
              {!hideClose && (
                <Dialog.Close
                  render={(props) => (
                    <Button
                      {...props}
                      variant="ghost"
                      shape="square"
                      size="sm"
                      icon={<X size={16} />}
                      aria-label="关闭"
                    />
                  )}
                />
              )}
            </div>
          )}
          <div className={cn("min-h-0 flex-1 overflow-y-auto", bodyClassName ?? "p-5")}>
            {children}
          </div>
          {footer && (
            <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t border-kumo-hairline bg-kumo-elevated px-5 py-3.5">
              {footer}
            </div>
          )}
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export function ModalFooter({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-kumo-hairline bg-kumo-elevated px-5 py-3.5",
        className,
      )}
    >
      {children}
    </div>
  );
}

export function SectionCard({
  title,
  description,
  children,
  className,
  actions,
}: {
  title?: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  className?: string;
  actions?: ReactNode;
}) {
  return (
    <section
      className={cn(
        "rounded-xl border border-kumo-line bg-kumo-base p-4",
        className,
      )}
    >
      {(title || description || actions) && (
        <div className="mb-3 flex items-start justify-between gap-3">
          <div className="min-w-0">
            {title && (
              <h3 className="text-sm font-semibold text-kumo-strong">{title}</h3>
            )}
            {description && (
              <p className="mt-1 text-xs leading-relaxed text-kumo-subtle">
                {description}
              </p>
            )}
          </div>
          {actions && <div className="shrink-0">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export function FormGrid({
  children,
  cols = 2,
}: {
  children: ReactNode;
  cols?: 1 | 2 | 3;
}) {
  return (
    <div
      className={cn(
        "grid gap-4",
        cols === 1 && "grid-cols-1",
        cols === 2 && "grid-cols-1 sm:grid-cols-2",
        cols === 3 && "grid-cols-1 sm:grid-cols-3",
      )}
    >
      {children}
    </div>
  );
}
