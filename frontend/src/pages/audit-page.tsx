import { useQuery } from "@tanstack/react-query";
import { ScrollText } from "lucide-react";
import { useState } from "react";

import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState, LoadingState, PageHeader } from "@/components/ui/page-header";
import { Select } from "@/components/ui/select";
import { fetchFamilies, fetchFamilyAuditLogs, fetchMyAuditLogs } from "@/lib/api";

export function AuditPage() {
  const [scope, setScope] = useState<"mine" | "family">("mine");
  const [selectedFamilyId, setSelectedFamilyId] = useState("");

  const familiesQuery = useQuery({
    queryKey: ["families"],
    queryFn: fetchFamilies,
  });

  const adminFamilies = (familiesQuery.data ?? []).filter((f) => f.my_role === "admin");
  const activeAdminFamily =
    adminFamilies.find((f) => f.id === selectedFamilyId) ?? adminFamilies[0];

  const myLogsQuery = useQuery({
    queryKey: ["audit-logs", "mine"],
    queryFn: () => fetchMyAuditLogs(100),
    enabled: scope === "mine",
  });

  const familyLogsQuery = useQuery({
    queryKey: ["audit-logs", "family", activeAdminFamily?.id],
    queryFn: () => fetchFamilyAuditLogs(activeAdminFamily!.id, 100),
    enabled: scope === "family" && Boolean(activeAdminFamily?.id),
  });

  const activeQuery = scope === "mine" ? myLogsQuery : familyLogsQuery;
  const logs = activeQuery.data ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Audit History"
        description="Immutable log of logins, uploads, downloads, shares, and key events. Never records passwords, keys, or plaintext contents."
        breadcrumbs={[{ label: "Dashboard", to: "/dashboard" }, { label: "Activity & Audit Logs" }]}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant={scope === "mine" ? "default" : "outline"}
              size="sm"
              onClick={() => setScope("mine")}
            >
              My Activity
            </Button>
            {adminFamilies.length > 0 && (
              <Button
                type="button"
                variant={scope === "family" ? "default" : "outline"}
                size="sm"
                onClick={() => setScope("family")}
              >
                Family Admin Logs
              </Button>
            )}
          </div>
        }
      />

      {scope === "family" && adminFamilies.length > 1 && (
        <div className="max-w-xs">
          <Select
            aria-label="Select family for audit logs"
            value={activeAdminFamily?.id ?? ""}
            onChange={(e) => setSelectedFamilyId(e.target.value)}
          >
            {adminFamilies.map((f) => (
              <option key={f.id} value={f.id}>
                {f.name}
              </option>
            ))}
          </Select>
        </div>
      )}

      {activeQuery.isError && (
        <Alert variant="error">Could not load security audit history right now.</Alert>
      )}

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <ScrollText className="h-5 w-5 text-primary" aria-hidden="true" />
            <CardTitle>
              {scope === "mine" ? "Personal Security Events" : "Family Security Events"}
            </CardTitle>
          </div>
          <CardDescription>Most recent 100 security events.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {activeQuery.isLoading ? (
            <LoadingState message="Loading audit history..." />
          ) : logs.length > 0 ? (
            logs.map((entry) => (
              <div
                key={entry.id}
                className="flex flex-col justify-between gap-2 rounded-lg border border-border px-3.5 py-2.5 text-xs sm:flex-row sm:items-center"
              >
                <div className="space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-foreground">{entry.action}</span>
                    <Badge variant={entry.outcome === "success" ? "success" : "destructive"}>
                      {entry.outcome}
                    </Badge>
                    <span className="text-muted-foreground">
                      {entry.resource_type}
                      {entry.resource_id ? ` (${entry.resource_id.slice(0, 8)}...)` : ""}
                    </span>
                  </div>
                  <p className="text-muted-foreground">
                    IP: {entry.ip_address || "internal"} •{" "}
                    {new Date(entry.created_at).toLocaleString()}
                  </p>
                </div>
              </div>
            ))
          ) : (
            <EmptyState
              icon={ScrollText}
              title="No Audit Events Yet"
              description="Authentication, document, sharing, and key actions appear here automatically."
            />
          )}
        </CardContent>
      </Card>
    </div>
  );
}
