import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, MailPlus, Trash2, Users } from "lucide-react";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { Link, useParams } from "react-router-dom";
import { z } from "zod";

import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ConfirmDialog } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { EmptyState, LoadingState, PageHeader } from "@/components/ui/page-header";
import { Select } from "@/components/ui/select";
import { useToast } from "@/components/ui/toast";
import {
  ApiError,
  type FamilyMember,
  type FamilyRole,
  createInvitation,
  fetchFamilies,
  fetchFamilyMembers,
  fetchInvitations,
  removeMember,
  revokeInvitation,
  updateMemberRole,
} from "@/lib/api";
import { useAuth } from "@/lib/auth";

const inviteSchema = z.object({
  email: z.string().trim().email("Enter a valid email address."),
  role: z.enum(["admin", "member", "viewer"]),
});

export function FamilyPage() {
  const { familyId } = useParams();
  const { profile } = useAuth();
  const { notify } = useToast();
  const queryClient = useQueryClient();

  const [latestInviteToken, setLatestInviteToken] = useState<string | null>(null);
  const [copiedInvite, setCopiedInvite] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [removeTarget, setRemoveTarget] = useState<FamilyMember | null>(null);

  const familiesQuery = useQuery({
    queryKey: ["families"],
    queryFn: fetchFamilies,
  });

  const activeFamily = familyId
    ? familiesQuery.data?.find((f) => f.id === familyId)
    : familiesQuery.data?.[0];

  const resolvedFamilyId = activeFamily?.id ?? "";
  const isAdmin = activeFamily?.my_role === "admin";

  const membersQuery = useQuery({
    queryKey: ["families", resolvedFamilyId, "members"],
    queryFn: () => fetchFamilyMembers(resolvedFamilyId),
    enabled: Boolean(resolvedFamilyId),
  });

  const invitationsQuery = useQuery({
    queryKey: ["families", resolvedFamilyId, "invitations"],
    queryFn: () => fetchInvitations(resolvedFamilyId),
    enabled: Boolean(resolvedFamilyId) && isAdmin,
  });

  const inviteForm = useForm<z.infer<typeof inviteSchema>>({
    resolver: zodResolver(inviteSchema),
    defaultValues: { email: "", role: "member" },
  });

  const inviteMutation = useMutation({
    mutationFn: (values: z.infer<typeof inviteSchema>) =>
      createInvitation(resolvedFamilyId, values),
    onSuccess: async (created) => {
      setActionError(null);
      setLatestInviteToken(created.invite_token);
      setCopiedInvite(false);
      inviteForm.reset({ email: "", role: "member" });
      await queryClient.invalidateQueries({
        queryKey: ["families", resolvedFamilyId, "invitations"],
      });
      notify({
        title: "Invitation created",
        description: `One-time invite generated for ${created.invitee_email}.`,
        variant: "success",
      });
    },
    onError: (err) => {
      const msg = err instanceof ApiError ? err.message : "Could not create invitation.";
      setActionError(msg);
      notify({ title: "Invitation error", description: msg, variant: "error" });
    },
  });

  const roleMutation = useMutation({
    mutationFn: ({ userId, role }: { userId: string; role: FamilyRole }) =>
      updateMemberRole(resolvedFamilyId, userId, role),
    onSuccess: async () => {
      setActionError(null);
      await queryClient.invalidateQueries({
        queryKey: ["families", resolvedFamilyId, "members"],
      });
      notify({ title: "Member role updated", variant: "success" });
    },
    onError: (err) => {
      const msg = err instanceof ApiError ? err.message : "Could not update role.";
      setActionError(msg);
      notify({ title: "Role update failed", description: msg, variant: "error" });
    },
  });

  const removeMutation = useMutation({
    mutationFn: (userId: string) => removeMember(resolvedFamilyId, userId),
    onSuccess: async () => {
      setRemoveTarget(null);
      setActionError(null);
      await queryClient.invalidateQueries({
        queryKey: ["families", resolvedFamilyId, "members"],
      });
      notify({ title: "Member removed from workspace", variant: "info" });
    },
    onError: (err) => {
      setRemoveTarget(null);
      const msg = err instanceof ApiError ? err.message : "Could not remove member.";
      setActionError(msg);
      notify({ title: "Removal failed", description: msg, variant: "error" });
    },
  });

  const revokeInviteMutation = useMutation({
    mutationFn: (invitationId: string) => revokeInvitation(resolvedFamilyId, invitationId),
    onSuccess: async () => {
      setActionError(null);
      await queryClient.invalidateQueries({
        queryKey: ["families", resolvedFamilyId, "invitations"],
      });
      notify({ title: "Invitation revoked", variant: "info" });
    },
    onError: (err) => {
      const msg = err instanceof ApiError ? err.message : "Could not revoke invitation.";
      setActionError(msg);
      notify({ title: "Revocation failed", description: msg, variant: "error" });
    },
  });

  const handleCopyInviteLink = async () => {
    if (!latestInviteToken) return;
    const url = `${window.location.origin}/register?invite=${latestInviteToken}`;
    try {
      await navigator.clipboard.writeText(url);
      setCopiedInvite(true);
      notify({ title: "Invite link copied to clipboard", variant: "success" });
    } catch {
      notify({ title: "Copy failed", description: "Copy the link manually below.", variant: "error" });
    }
  };

  if (familiesQuery.isLoading) {
    return <LoadingState message="Loading family workspace..." />;
  }

  if (!activeFamily) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Family Members"
          description="Manage family roles, invitations, and membership isolation."
        />
        <EmptyState
          icon={Users}
          title="No Family Workspace Selected"
          description="Create a family workspace or accept an invitation from your dashboard first."
          action={
            <Link to="/dashboard" className={buttonVariants({ size: "sm" })}>
              Return to Dashboard
            </Link>
          }
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title={activeFamily.name}
        description={`Your role: ${activeFamily.my_role}. Admins manage membership only and never gain implicit decryption access to private documents.`}
        breadcrumbs={[{ label: "Dashboard", to: "/dashboard" }, { label: "Family Members" }]}
        actions={
          familiesQuery.data && familiesQuery.data.length > 1 ? (
            <div className="flex flex-wrap gap-2">
              {familiesQuery.data.map((fam) => (
                <Link
                  key={fam.id}
                  to={`/families/${fam.id}`}
                  className={buttonVariants({
                    variant: fam.id === activeFamily.id ? "default" : "outline",
                    size: "sm",
                  })}
                >
                  {fam.name}
                </Link>
              ))}
            </div>
          ) : undefined
        }
      />

      {actionError && <Alert variant="error">{actionError}</Alert>}

      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Users className="h-5 w-5 text-primary" aria-hidden="true" />
            <CardTitle>Family Members</CardTitle>
          </div>
          <CardDescription>
            Roles govern uploads and membership: Admin (membership), Member (upload & share), Viewer
            (read shared docs).
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {membersQuery.isLoading ? (
            <LoadingState message="Loading members..." />
          ) : (
            membersQuery.data?.map((member) => (
              <div
                key={member.user_id}
                className="flex flex-col justify-between gap-3 rounded-lg border border-border p-3.5 sm:flex-row sm:items-center"
              >
                <div>
                  <p className="text-sm font-medium">
                    {member.full_name}{" "}
                    {member.user_id === profile?.user.id && (
                      <Badge variant="secondary" className="ml-1">
                        You
                      </Badge>
                    )}
                  </p>
                  <p className="text-xs text-muted-foreground">{member.email}</p>
                </div>

                <div className="flex items-center gap-2">
                  {isAdmin ? (
                    <>
                      <Select
                        aria-label={`Role for ${member.email}`}
                        value={member.role}
                        disabled={roleMutation.isPending}
                        onChange={(e) =>
                          roleMutation.mutate({
                            userId: member.user_id,
                            role: e.target.value as FamilyRole,
                          })
                        }
                        className="h-8 w-28 text-xs"
                      >
                        <option value="admin">admin</option>
                        <option value="member">member</option>
                        <option value="viewer">viewer</option>
                      </Select>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        aria-label={`Remove ${member.email}`}
                        disabled={removeMutation.isPending}
                        onClick={() => setRemoveTarget(member)}
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      </Button>
                    </>
                  ) : (
                    <Badge variant="secondary">{member.role}</Badge>
                  )}
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>

      {isAdmin && (
        <div className="grid gap-4 md:grid-cols-2">
          <Card>
            <CardHeader>
              <div className="flex items-center gap-2">
                <MailPlus className="h-5 w-5 text-primary" aria-hidden="true" />
                <CardTitle>Invite Family Member</CardTitle>
              </div>
              <CardDescription>
                Generates a single-use invitation token valid for 72 hours.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <form
                className="space-y-3"
                onSubmit={inviteForm.handleSubmit((v) => inviteMutation.mutate(v))}
                noValidate
              >
                <div className="space-y-1">
                  <label htmlFor="invite-email" className="text-xs font-medium">
                    Invitee Email
                  </label>
                  <Input
                    id="invite-email"
                    type="email"
                    placeholder="family.member@example.com"
                    {...inviteForm.register("email")}
                  />
                  {inviteForm.formState.errors.email && (
                    <p className="text-xs text-rose-600 dark:text-rose-400">
                      {inviteForm.formState.errors.email.message}
                    </p>
                  )}
                </div>
                <div className="flex gap-2">
                  <Select
                    aria-label="Invited member role"
                    {...inviteForm.register("role")}
                    className="flex-1"
                  >
                    <option value="member">Member</option>
                    <option value="viewer">Viewer</option>
                    <option value="admin">Administrator</option>
                  </Select>
                  <Button type="submit" disabled={inviteMutation.isPending}>
                    {inviteMutation.isPending ? "Sending..." : "Send Invite"}
                  </Button>
                </div>
              </form>

              {latestInviteToken && (
                <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <p className="font-medium text-emerald-800 dark:text-emerald-300">
                      Share this one-time registration link securely:
                    </p>
                    <Button type="button" size="sm" variant="outline" onClick={handleCopyInviteLink}>
                      {copiedInvite ? (
                        <Check className="h-3.5 w-3.5" aria-hidden="true" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                      )}
                      {copiedInvite ? "Copied" : "Copy Link"}
                    </Button>
                  </div>
                  <code className="block break-all text-foreground">
                    {`${window.location.origin}/register?invite=${latestInviteToken}`}
                  </code>
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Invitations</CardTitle>
              <CardDescription>Track or revoke pending invitations.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-2">
              {invitationsQuery.data && invitationsQuery.data.length > 0 ? (
                invitationsQuery.data.map((inv) => (
                  <div
                    key={inv.id}
                    className="flex items-center justify-between gap-2 rounded-lg border border-border px-3 py-2.5 text-xs"
                  >
                    <div className="min-w-0">
                      <p className="truncate font-medium">{inv.invitee_email}</p>
                      <p className="text-muted-foreground">
                        {inv.role} • {inv.status}
                      </p>
                    </div>
                    {inv.status === "pending" && (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={revokeInviteMutation.isPending}
                        onClick={() => revokeInviteMutation.mutate(inv.id)}
                      >
                        Revoke
                      </Button>
                    )}
                  </div>
                ))
              ) : (
                <p className="text-sm text-muted-foreground">No invitations created yet.</p>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      <ConfirmDialog
        open={Boolean(removeTarget)}
        onClose={() => setRemoveTarget(null)}
        onConfirm={() => removeTarget && removeMutation.mutate(removeTarget.user_id)}
        title="Remove family member?"
        description={
          removeTarget
            ? `Removing ${removeTarget.full_name} (${removeTarget.email}) revokes their workspace membership and removes their future access to shared family documents.`
            : ""
        }
        confirmLabel="Remove Member"
        destructive
        isPending={removeMutation.isPending}
      />
    </div>
  );
}
