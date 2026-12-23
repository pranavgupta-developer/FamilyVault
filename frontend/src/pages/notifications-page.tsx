import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Bell, CheckCheck, RefreshCw, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState, LoadingState, PageHeader } from "@/components/ui/page-header";
import { useToast } from "@/components/ui/toast";
import {
  ApiError,
  checkExpirations,
  fetchNotifications,
  markAllNotificationsRead,
  markNotificationRead,
} from "@/lib/api";

export function NotificationsPage() {
  const queryClient = useQueryClient();
  const { notify } = useToast();
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [checkFeedback, setCheckFeedback] = useState<string | null>(null);

  const notificationsQuery = useQuery({
    queryKey: ["notifications", { unreadOnly }],
    queryFn: () => fetchNotifications(unreadOnly),
  });

  const checkMutation = useMutation({
    mutationFn: checkExpirations,
    onSuccess: async (res) => {
      const msg =
        `Generated ${res.generated_count} new reminder(s). ` +
        (res.smtp_enabled
          ? `Email alerts sent: ${res.emailed_count}.`
          : "SMTP email alerts are disabled in configuration.");
      setCheckFeedback(msg);
      await queryClient.invalidateQueries({ queryKey: ["notifications"] });
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      notify({ title: "Expiration scan completed", description: msg, variant: "success" });
    },
    onError: (err) => {
      notify({
        title: "Expiration check failed",
        description: err instanceof ApiError ? err.message : "Could not check expirations.",
        variant: "error",
      });
    },
  });

  const markReadMutation = useMutation({
    mutationFn: markNotificationRead,
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["notifications"] });
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
    },
    onError: (err) => {
      notify({
        title: "Action failed",
        description: err instanceof ApiError ? err.message : "Could not mark notification as read.",
        variant: "error",
      });
    },
  });

  const markAllMutation = useMutation({
    mutationFn: markAllNotificationsRead,
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["notifications"] });
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      notify({ title: "All notifications marked read", variant: "success" });
    },
    onError: (err) => {
      notify({
        title: "Action failed",
        description: err instanceof ApiError ? err.message : "Could not mark all notifications read.",
        variant: "error",
      });
    },
  });

  const unreadCount = notificationsQuery.data?.unread_count ?? 0;
  const items = notificationsQuery.data?.items ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Expiration & Renewal Reminders"
        description="Track upcoming document expirations without exposing decrypted document contents."
        breadcrumbs={[{ label: "Dashboard", to: "/dashboard" }, { label: "Notifications" }]}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => checkMutation.mutate()}
              disabled={checkMutation.isPending}
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${checkMutation.isPending ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              {checkMutation.isPending ? "Checking..." : "Check Expirations"}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => markAllMutation.mutate()}
              disabled={unreadCount === 0 || markAllMutation.isPending}
            >
              <CheckCheck className="h-3.5 w-3.5" aria-hidden="true" />
              Mark All Read
            </Button>
          </div>
        }
      />

      <Alert variant="info">
        <div className="flex items-center gap-2 text-xs">
          <ShieldCheck className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
          <span>
            Privacy guarantee: External email alerts (when SMTP is enabled) send only a reminder
            count—never document titles, categories, or decrypted contents.
          </span>
        </div>
      </Alert>

      {checkFeedback && <Alert variant="success">{checkFeedback}</Alert>}

      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Bell className="h-5 w-5 text-primary" aria-hidden="true" />
              <CardTitle>Notification Dashboard</CardTitle>
              <Badge variant={unreadCount > 0 ? "warning" : "secondary"}>
                {unreadCount} unread
              </Badge>
            </div>
            <div className="flex gap-2">
              <Button
                type="button"
                variant={!unreadOnly ? "default" : "outline"}
                size="sm"
                onClick={() => setUnreadOnly(false)}
              >
                All
              </Button>
              <Button
                type="button"
                variant={unreadOnly ? "default" : "outline"}
                size="sm"
                onClick={() => setUnreadOnly(true)}
              >
                Unread
              </Button>
            </div>
          </div>
          <CardDescription>
            Reminders are generated at 30-day, 7-day, and expired milestones.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {notificationsQuery.isLoading ? (
            <LoadingState message="Loading notifications..." />
          ) : items.length > 0 ? (
            items.map((item) => (
              <div
                key={item.id}
                className="flex flex-col justify-between gap-3 rounded-lg border border-border p-3.5 sm:flex-row sm:items-center"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <p className="text-sm font-medium">{item.title}</p>
                    <Badge
                      variant={
                        item.notification_type === "document_expired" ? "destructive" : "warning"
                      }
                    >
                      {item.notification_type === "document_expired" ? "Expired" : "Expiring Soon"}
                    </Badge>
                    {!item.is_read && <Badge variant="default">Unread</Badge>}
                  </div>
                  <p className="text-xs text-muted-foreground">{item.message}</p>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <Link
                    to={`/families/${item.family_id}/documents/${item.document_id}`}
                    className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                  >
                    Open Document
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </Link>
                  {!item.is_read && (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={markReadMutation.isPending}
                      onClick={() => markReadMutation.mutate(item.id)}
                    >
                      Mark Read
                    </Button>
                  )}
                </div>
              </div>
            ))
          ) : (
            <EmptyState
              icon={Bell}
              title="No notifications to display"
              description={
                unreadOnly
                  ? "You are all caught up on unread renewal alerts."
                  : "No upcoming document expirations triggered yet."
              }
            />
          )}
        </CardContent>
      </Card>
    </div>
  );
}
