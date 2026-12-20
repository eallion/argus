import { useEffect, useState } from "react";
import {
  Badge,
  Button,
  Checkbox,
  Empty,
  Loader,
} from "@cloudflare/kumo";
import {
  ArrowsClockwise,
  Bell,
  CaretDown,
  CaretUp,
  Trash,
} from "@phosphor-icons/react";
import { notificationsApi } from "../api";
import type { NotificationItem } from "../types";
import { formatFullDateTime } from "../utils";
import { toast } from "../toast";
import { Modal } from "./ui";

interface NotificationCenterProps {
  open: boolean;
  onClose: () => void;
  unreadCount: number;
  refreshSignal: number;
  onSetUnreadCount: (count: number) => void;
  onRefreshUnreadCount: () => Promise<void> | void;
  requestConfirm: (options: {
    title?: string;
    message: string;
    okText?: string;
    cancelText?: string;
    danger?: boolean;
  }) => Promise<boolean>;
}

function levelBadge(level: string) {
  if (level === "critical") return <Badge variant="error">紧急告警</Badge>;
  if (level === "warning") return <Badge variant="warning">警告</Badge>;
  if (level === "notice") return <Badge variant="orange">注意</Badge>;
  return <Badge variant="info">信息</Badge>;
}

export function NotificationCenter({
  open,
  onClose,
  unreadCount,
  refreshSignal,
  onSetUnreadCount,
  onRefreshUnreadCount,
  requestConfirm,
}: NotificationCenterProps) {
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [loading, setLoading] = useState(false);
  const [expandedId, setExpandedId] = useState<number | null>(null);

  const loadNotifications = async (onlyUnread: boolean) => {
    setLoading(true);
    try {
      const data = await notificationsApi.list(100, 0, onlyUnread);
      setNotifications(data.list || []);
      onSetUnreadCount(data.unread_count || 0);
    } catch {
      setNotifications([]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!open) return;
    void loadNotifications(unreadOnly);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, unreadOnly, refreshSignal]);

  useEffect(() => {
    if (!open) setExpandedId(null);
  }, [open]);

  const handleMarkRead = async (id: number) => {
    try {
      const res = await notificationsApi.markRead(id);
      setNotifications((prev) => {
        if (unreadOnly) return prev.filter((n) => n.id !== id);
        return prev.map((n) => (n.id === id ? { ...n, is_read: true } : n));
      });
      if (res && res.unread_count !== undefined) {
        onSetUnreadCount(res.unread_count);
      } else {
        await onRefreshUnreadCount();
      }
    } catch {
      // handled centrally
    }
  };

  const handleDelete = async (id: number) => {
    const ok = await requestConfirm({
      title: "删除通知",
      message: "确定要删除这条通知记录吗？删除后不可恢复。",
      okText: "删除",
      danger: true,
    });
    if (!ok) return;
    try {
      const res = await notificationsApi.remove(id);
      toast("已删除该条通知", "success");
      setNotifications((prev) => prev.filter((n) => n.id !== id));
      if (expandedId === id) setExpandedId(null);
      if (res && res.unread_count !== undefined) {
        onSetUnreadCount(res.unread_count);
      } else {
        await onRefreshUnreadCount();
      }
    } catch {
      // handled centrally
    }
  };

  const handleMarkAllRead = async () => {
    try {
      await notificationsApi.markRead(0, true);
      toast("已全部标记为已读", "success");
      await onRefreshUnreadCount();
      await loadNotifications(unreadOnly);
    } catch {
      // handled centrally
    }
  };

  const handleClear = async () => {
    const ok = await requestConfirm({
      title: "清空历史通知",
      message: "确定要清空系统内所有历史通知记录吗？此操作不可撤销。",
      okText: "确认清空",
      cancelText: "取消",
      danger: true,
    });
    if (!ok) return;
    try {
      await notificationsApi.clear();
      toast("历史通知记录已全部清空", "success");
      await onRefreshUnreadCount();
      await loadNotifications(unreadOnly);
    } catch {
      // handled centrally
    }
  };

  const handleToggleExpand = (item: NotificationItem) => {
    if (expandedId === item.id) {
      setExpandedId(null);
      return;
    }
    setExpandedId(item.id);
    if (!item.is_read) {
      void handleMarkRead(item.id);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="系统消息中心"
      titleExtra={
        unreadCount > 0 ? (
          <Badge variant="secondary">{unreadCount} 条未读</Badge>
        ) : undefined
      }
      className="max-w-3xl"
      bodyClassName="p-0 flex flex-col"
      footer={
        <>
          <span className="text-xs text-kumo-subtle">
            监控巡检与告警测试均会自动记录在此
          </span>
          <Button type="button" variant="secondary" onClick={onClose}>
            关闭
          </Button>
        </>
      }
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-kumo-hairline bg-kumo-elevated px-5 py-2.5">
        <Checkbox
          label="仅显示未读"
          checked={unreadOnly}
          onCheckedChange={(v) => setUnreadOnly(!!v)}
        />
        <div className="flex flex-wrap items-center gap-1.5">
          <Button
            type="button"
            variant="ghost"
            shape="square"
            size="sm"
            icon={<ArrowsClockwise size={15} />}
            aria-label="刷新消息列表"
            loading={loading}
            onClick={() => void loadNotifications(unreadOnly)}
            title="刷新消息列表"
          />
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => void handleMarkAllRead()}
          >
            全部已读
          </Button>
          <Button
            type="button"
            variant="secondary-destructive"
            size="sm"
            onClick={() => void handleClear()}
          >
            清空历史
          </Button>
        </div>
      </div>

      <div className="min-h-[280px] flex-1 overflow-y-auto p-4">
        {loading ? (
          <div className="flex items-center justify-center gap-2 py-12 text-xs text-kumo-subtle">
            <Loader size="sm" />
            加载通知记录中...
          </div>
        ) : notifications.length === 0 ? (
          <Empty
            size="sm"
            icon={<Bell size={34} className="text-kumo-inactive" />}
            title="暂无系统通知记录"
            description="监控巡检与告警测试产生的消息会显示在这里。"
          />
        ) : (
          <div className="flex flex-col gap-2">
            {notifications.map((item) => {
              const isUnread = !item.is_read;
              const isOpen = expandedId === item.id;
              const level = item.level || "info";
              const target = item.target_host || item.target || "";
              return (
                <div
                  key={item.id}
                  className={`overflow-hidden rounded-lg border transition-colors ${
                    isUnread
                      ? "border-kumo-brand/40 bg-kumo-info-tint"
                      : "border-kumo-line bg-kumo-base"
                  }`}
                >
                  <button
                    type="button"
                    className="flex w-full items-start justify-between gap-3 px-3 py-2.5 text-left hover:bg-kumo-tint"
                    onClick={() => handleToggleExpand(item)}
                  >
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                      {isUnread && (
                        <span className="size-2 shrink-0 rounded-full bg-kumo-brand" />
                      )}
                      <span
                        className={`text-sm text-kumo-default ${
                          isUnread ? "font-semibold" : "font-medium"
                        }`}
                      >
                        {item.title}
                      </span>
                      {levelBadge(level)}
                      {item.type === "test" && (
                        <Badge variant="secondary">测试消息</Badge>
                      )}
                      {item.type === "summary" && (
                        <Badge variant="purple">合并汇总</Badge>
                      )}
                      {target && (
                        <Badge variant="outline">
                          <span className="font-mono">{target}</span>
                        </Badge>
                      )}
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <span className="whitespace-nowrap text-xs text-kumo-subtle">
                        {formatFullDateTime(item.created_at)}
                      </span>
                      {isOpen ? (
                        <CaretUp size={14} className="text-kumo-subtle" />
                      ) : (
                        <CaretDown size={14} className="text-kumo-subtle" />
                      )}
                    </div>
                  </button>
                  {isOpen && (
                    <div className="border-t border-kumo-hairline px-3 py-2.5">
                      <div className="whitespace-pre-wrap break-words text-xs leading-relaxed text-kumo-default">
                        {item.content}
                      </div>
                      <div className="mt-2 flex items-center justify-end gap-1.5">
                        {isUnread && (
                          <Button
                            type="button"
                            variant="ghost"
                            size="xs"
                            onClick={() => void handleMarkRead(item.id)}
                          >
                            标为已读
                          </Button>
                        )}
                        <Button
                          type="button"
                          variant="ghost"
                          size="xs"
                          icon={<Trash size={12} />}
                          className="text-kumo-danger"
                          onClick={() => void handleDelete(item.id)}
                        >
                          删除
                        </Button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </Modal>
  );
}
