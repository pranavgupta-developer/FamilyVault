import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowRight,
  Bell,
  Clock,
  FileLock2,
  HardDrive,
  Plus,
  Share2,
  Shield,
  UploadCloud,
  Users,
} from "lucide-react";
import { useForm } from "react-hook-form";
import { Link } from "react-router-dom";
import { z } from "zod";

import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { PageHeader } from "@/components/ui/page-header";
import { useToast } from "@/components/ui/toast";
import {
  ApiError,
  acceptInvitation,
  createFamily,
  fetchDashboardSummary,
  fetchFamilies,
} from "@/lib/api";
import { useAuth } from "@/lib/auth";

const createFamilySchema = z.object({
  name: z.string().trim().min(2, "Family name must be at least 2 characters.").max(120),
});

const acceptInviteSchema = z.object({
  token: z.string().trim().min(16, "Paste a valid invitation token (at least 16 characters)."),
});

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function DashboardPage() {
  const { profile, unlockedKey, refreshAuth } = useAuth();
  const { notify } = useToast();
  const queryClient = useQueryClient();

  const familiesQuery = useQuery({
    queryKey: ["families"],
    queryFn: fetchFamilies,
  });

  const dashboardQuery = useQuery({
    queryKey: ["dashboard", "summary"],
    queryFn: fetchDashboardSummary,
    retry: false,
  });

  const createForm = useForm<z.infer<typeof createFamilySchema>>({
    resolver: zodResolver(createFamilySchema),
    defaultValues: { name: "" },
  });

  const inviteForm = useForm<z.infer<typeof acceptInviteSchema>>({
    resolver: zodResolver(acceptInviteSchema),
    defaultValues: { token: "" },
  });

  const createMutation = useMutation({
    mutationFn: createFamily,
    onSuccess: async (created) => {
      createForm.reset();
      await queryClient.invalidateQueries({ queryKey: ["families"] });
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      await refreshAuth();
      notify({
        title: "Family workspace created",
        description: `"${created.name}" is ready.`,
        variant: "success",
      });
    },
    onError: (err) => {
      notify({
        title: "Could not create family",
        description: err instanceof ApiError ? err.message : "Request failed.",
        variant: "error",
      });
    },
  });

  const acceptMutation = useMutation({
    mutationFn: (values: z.infer<typeof acceptInviteSchema>) => acceptInvitation(values.token),
    onSuccess: async () => {
      inviteForm.reset();
      await queryClient.invalidateQueries({ queryKey: ["families"] });
      await queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      await refreshAuth();
      notify({
        title: "Joined family workspace",
        description: "Visit Vault Keys to initialize or verify your keys.",
        variant: "success",
      });
    },
    onError: (err) => {
      notify({
        title: "Invitation failed",
        description: err instanceof ApiError ? err.message : "Invalid or expired token.",
        variant: "error",
      });
    },
  });

  const summary = dashboardQuery.data;
  const quotaPct = summary
    ? Math.min(100, Math.round((summary.storage_used_bytes / Math.max(1, summary.storage_quota_bytes)) * 100))
    : 0;

  return (
    <div className="space-y-6">
      <PageHeader
        title={`Welcome, ${profile?.user.full_name ?? "Member"}`}
        description="Overview of your encrypted locker documents, shared items, expirations, and family workspaces."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant={unlockedKey ? "success" : "warning"}>
              {unlockedKey ? `Vault Unlocked (v${unlockedKey.keyVersion})` : "Vault Locked"}
            </Badge>
            <Link to="/upload" className={buttonVariants({ size: "sm" })}>
              <UploadCloud className="h-3.5 w-3.5" aria-hidden="true" />
              Upload Document
            </Link>
          </div>
        }
      />

      {!unlockedKey && (
        <Alert variant="warning" title="Vault Keys Are Locked">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>Unlock your Vault Keys to upload, decrypt, or share encrypted files.</span>
            <Link to="/keys" className={buttonVariants({ variant: "outline", size: "sm" })}>
              Open Vault Keys
            </Link>
          </div>
        </Alert>
      )}

      {summary && (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Card>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between">
                <FileLock2 className="h-4 w-4 text-primary" aria-hidden="true" />
                <Badge variant="secondary">Owned</Badge>
              </div>
              <CardTitle className="pt-1 text-2xl">{summary.total_owned_documents}</CardTitle>
              <CardDescription>
                <Link to="/documents" className="text-primary hover:underline">
                  My Encrypted Documents
                </Link>
              </CardDescription>
            </CardHeader>
          </Card>

          <Card>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between">
                <Share2 className="h-4 w-4 text-primary" aria-hidden="true" />
                <Badge variant="secondary">Shared</Badge>
              </div>
              <CardTitle className="pt-1 text-2xl">{summary.total_shared_with_me}</CardTitle>
              <CardDescription>
                <Link to="/shared" className="text-primary hover:underline">
                  Shared With Me
                </Link>
              </CardDescription>
            </CardHeader>
          </Card>

          <Card>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between">
                <HardDrive className="h-4 w-4 text-primary" aria-hidden="true" />
                <Badge variant="secondary">{quotaPct}%</Badge>
              </div>
              <CardTitle className="pt-1 text-2xl">
                {formatBytes(summary.storage_used_bytes)}
              </CardTitle>
              <CardDescription>
                of {formatBytes(summary.storage_quota_bytes)} quota
              </CardDescription>
            </CardHeader>
          </Card>

          <Card>
            <CardHeader className="pb-3">
              <div className="flex items-center justify-between">
                <Bell className="h-4 w-4 text-primary" aria-hidden="true" />
                <Badge variant={summary.upcoming_expirations_count > 0 ? "warning" : "secondary"}>
                  {summary.unread_notifications_count} unread
                </Badge>
              </div>
              <CardTitle className="pt-1 text-2xl">{summary.upcoming_expirations_count}</CardTitle>
              <CardDescription>
                <Link to="/notifications" className="text-primary hover:underline">
                  Upcoming Expirations
                </Link>
              </CardDescription>
            </CardHeader>
          </Card>
        </div>
      )}

      {summary && (
        <div className="grid gap-4 md:grid-cols-2">
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Clock className="h-4 w-4 text-primary" aria-hidden="true" />
                  <CardTitle className="text-base">Recently Accessed Documents</CardTitle>
                </div>
                <Link to="/family-documents" className="text-xs font-medium text-primary hover:underline">
                  View all
                </Link>
              </div>
            </CardHeader>
            <CardContent className="space-y-2 text-sm">
              {summary.recently_accessed.length > 0 ? (
                summary.recently_accessed.map((doc) => (
                  <Link
                    key={doc.id}
                    to={`/families/${doc.family_id}/documents/${doc.id}`}
                    className="flex items-center justify-between rounded-md border border-border px-3 py-2 text-xs transition-colors hover:bg-accent"
                  >
                    <span className="truncate font-medium">{doc.title}</span>
                    <Badge variant="secondary">{doc.access_type}</Badge>
                  </Link>
                ))
              ) : (
                <p className="text-xs text-muted-foreground">No documents accessed yet.</p>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Bell className="h-4 w-4 text-primary" aria-hidden="true" />
                  <CardTitle className="text-base">Upcoming Expirations</CardTitle>
                </div>
                <Link to="/notifications" className="text-xs font-medium text-primary hover:underline">
                  Reminders
                </Link>
              </div>
            </CardHeader>
            <CardContent className="space-y-2 text-sm">
              {summary.upcoming_expirations.length > 0 ? (
                summary.upcoming_expirations.map((doc) => (
                  <Link
                    key={doc.id}
                    to={`/families/${doc.family_id}/documents/${doc.id}`}
                    className="flex items-center justify-between rounded-md border border-border px-3 py-2 text-xs transition-colors hover:bg-accent"
                  >
                    <span className="truncate font-medium">{doc.title}</span>
                    <Badge variant="warning">{doc.expiration_date}</Badge>
                  </Link>
                ))
              ) : (
                <p className="text-xs text-muted-foreground">No upcoming document expirations.</p>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <Users className="h-5 w-5 text-primary" aria-hidden="true" />
              <Badge variant="secondary">{familiesQuery.data?.length ?? 0} Workspaces</Badge>
            </div>
            <CardTitle className="pt-2">Your Family Workspaces</CardTitle>
            <CardDescription>
              Access is strictly isolated to families you belong to.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {familiesQuery.data && familiesQuery.data.length > 0 ? (
              <ul className="space-y-2">
                {familiesQuery.data.map((family) => (
                  <li
                    key={family.id}
                    className="flex items-center justify-between rounded-md border border-border px-3 py-2.5"
                  >
                    <div>
                      <p className="text-sm font-medium">{family.name}</p>
                      <p className="text-xs text-muted-foreground">Role: {family.my_role}</p>
                    </div>
                    <Link
                      to={`/families/${family.id}`}
                      className={buttonVariants({ variant: "outline", size: "sm" })}
                    >
                      Manage
                      <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                    </Link>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-muted-foreground">
                You are not part of any family workspace yet. Create one or accept an invitation.
              </p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <Shield className="h-5 w-5 text-primary" aria-hidden="true" />
              <Badge variant="success">Authenticated</Badge>
            </div>
            <CardTitle className="pt-2">Create or Join Family Workspace</CardTitle>
            <CardDescription>
              Creating a family assigns you as its administrator (for member management only).
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <form
              className="space-y-1.5"
              onSubmit={createForm.handleSubmit((v) => createMutation.mutate(v))}
              noValidate
            >
              <label htmlFor="dash-create-family" className="text-xs font-medium">
                New Family Name
              </label>
              <div className="flex gap-2">
                <Input
                  id="dash-create-family"
                  placeholder="e.g., Sharma Family Vault"
                  {...createForm.register("name")}
                />
                <Button type="submit" disabled={createMutation.isPending}>
                  <Plus className="h-4 w-4" aria-hidden="true" />
                  {createMutation.isPending ? "Creating..." : "Create"}
                </Button>
              </div>
              {createForm.formState.errors.name && (
                <p className="text-xs text-rose-600 dark:text-rose-400">
                  {createForm.formState.errors.name.message}
                </p>
              )}
              {createMutation.error instanceof ApiError && (
                <p className="text-xs text-rose-600 dark:text-rose-400">
                  {createMutation.error.message}
                </p>
              )}
            </form>

            <div className="border-t border-border pt-4">
              <form
                className="space-y-1.5"
                onSubmit={inviteForm.handleSubmit((v) => acceptMutation.mutate(v))}
                noValidate
              >
                <label htmlFor="dash-invite-token" className="text-xs font-medium">
                  Have an Invitation Token?
                </label>
                <div className="flex gap-2">
                  <Input
                    id="dash-invite-token"
                    placeholder="Paste invitation token"
                    {...inviteForm.register("token")}
                  />
                  <Button type="submit" variant="outline" disabled={acceptMutation.isPending}>
                    {acceptMutation.isPending ? "Joining..." : "Join"}
                  </Button>
                </div>
                {inviteForm.formState.errors.token && (
                  <p className="text-xs text-rose-600 dark:text-rose-400">
                    {inviteForm.formState.errors.token.message}
                  </p>
                )}
                {acceptMutation.error instanceof ApiError && (
                  <p className="text-xs text-rose-600 dark:text-rose-400">
                    {acceptMutation.error.message}
                  </p>
                )}
              </form>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
