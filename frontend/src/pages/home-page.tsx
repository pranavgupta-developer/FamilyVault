import { useQuery } from "@tanstack/react-query";
import { Database, RefreshCw, Server, Shield } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";
import { fetchLiveness, fetchReadiness, fetchSystemInfo } from "@/lib/api";

export function HomePage() {
  const livenessQuery = useQuery({
    queryKey: ["health", "liveness"],
    queryFn: fetchLiveness,
    retry: false,
  });

  const readinessQuery = useQuery({
    queryKey: ["health", "readiness"],
    queryFn: fetchReadiness,
    retry: false,
  });

  const infoQuery = useQuery({
    queryKey: ["system", "info"],
    queryFn: fetchSystemInfo,
    retry: false,
  });

  const isRefreshing =
    livenessQuery.isFetching || readinessQuery.isFetching || infoQuery.isFetching;

  const handleRefresh = () => {
    void livenessQuery.refetch();
    void readinessQuery.refetch();
    void infoQuery.refetch();
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="System Foundation Status"
        description="Live connectivity, database readiness, and client-side E2EE posture verification."
        actions={
          <Button type="button" variant="outline" size="sm" onClick={handleRefresh} disabled={isRefreshing}>
            <RefreshCw
              className={`h-4 w-4 ${isRefreshing ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            Refresh Checks
          </Button>
        }
      />

      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <Server className="h-5 w-5 text-primary" aria-hidden="true" />
              <Badge variant={livenessQuery.isSuccess ? "success" : "warning"}>
                {livenessQuery.isLoading
                  ? "Checking..."
                  : livenessQuery.isSuccess
                    ? "Online"
                    : "Unavailable"}
              </Badge>
            </div>
            <CardTitle className="pt-2">Backend API</CardTitle>
            <CardDescription>FastAPI liveness probe (`/health`)</CardDescription>
          </CardHeader>
          <CardContent className="text-sm text-muted-foreground">
            {livenessQuery.data ? (
              <dl className="space-y-1">
                <div className="flex justify-between">
                  <dt>Version</dt>
                  <dd className="font-medium text-foreground">{livenessQuery.data.version}</dd>
                </div>
                <div className="flex justify-between">
                  <dt>Environment</dt>
                  <dd className="font-medium text-foreground">{livenessQuery.data.environment}</dd>
                </div>
              </dl>
            ) : (
              <p>Start the FastAPI backend to verify live API connectivity.</p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <Database className="h-5 w-5 text-primary" aria-hidden="true" />
              <Badge
                variant={
                  readinessQuery.data?.database === "connected"
                    ? "success"
                    : readinessQuery.isLoading
                      ? "warning"
                      : "destructive"
                }
              >
                {readinessQuery.isLoading
                  ? "Checking..."
                  : readinessQuery.data?.database === "connected"
                    ? "Connected"
                    : "Disconnected"}
              </Badge>
            </div>
            <CardTitle className="pt-2">Database</CardTitle>
            <CardDescription>Readiness probe (`/health/ready`)</CardDescription>
          </CardHeader>
          <CardContent className="text-sm text-muted-foreground">
            {readinessQuery.data ? (
              <p>
                Database state:{" "}
                <strong className="text-foreground">{readinessQuery.data.database}</strong>
              </p>
            ) : (
              <p>Waiting for database readiness response.</p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <Shield className="h-5 w-5 text-primary" aria-hidden="true" />
              <Badge variant="secondary">Phase {infoQuery.data?.phase ?? 10}</Badge>
            </div>
            <CardTitle className="pt-2">Security Posture</CardTitle>
            <CardDescription>Zero-knowledge E2EE & home-server deployment</CardDescription>
          </CardHeader>
          <CardContent className="text-sm text-muted-foreground">
            <p>
              {infoQuery.data?.e2ee_architecture
                ? `Active suite: ${infoQuery.data.e2ee_architecture}.`
                : "Client-side Argon2id + ECDH P-256 + AES-256-GCM encryption architecture."}
            </p>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
