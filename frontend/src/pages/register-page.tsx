import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Eye, EyeOff, UserPlus } from "lucide-react";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { z } from "zod";

import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  ApiError,
  previewInvitation,
  registerUser,
  registerViaInvite,
} from "@/lib/api";
import { useAuth } from "@/lib/auth";

const passwordRule = z
  .string()
  .min(12, "Password must be at least 12 characters.")
  .refine(
    (val) => /[A-Za-z]/.test(val) && /\d/.test(val) && val.trim() === val,
    "Include letters and numbers with no leading/trailing spaces.",
  );

const registerSchema = z.object({
  email: z.string().email("Enter a valid email address."),
  full_name: z.string().min(2, "Full name must be at least 2 characters."),
  password: passwordRule,
});

const inviteRegisterSchema = z.object({
  full_name: z.string().min(2, "Full name must be at least 2 characters."),
  password: passwordRule,
});

type RegisterFormValues = z.infer<typeof registerSchema>;
type InviteRegisterValues = z.infer<typeof inviteRegisterSchema>;

export function RegisterPage() {
  const [searchParams] = useSearchParams();
  const inviteToken = searchParams.get("invite") ?? "";
  const hasInvite = inviteToken.length >= 16;
  const navigate = useNavigate();
  const { refreshAuth } = useAuth();
  const [showPassword, setShowPassword] = useState(false);

  const invitePreviewQuery = useQuery({
    queryKey: ["invitation", "preview", inviteToken],
    queryFn: () => previewInvitation(inviteToken),
    enabled: hasInvite,
    retry: false,
  });

  const standardForm = useForm<RegisterFormValues>({
    resolver: zodResolver(registerSchema),
    defaultValues: { email: "", full_name: "", password: "" },
  });

  const inviteForm = useForm<InviteRegisterValues>({
    resolver: zodResolver(inviteRegisterSchema),
    defaultValues: { full_name: "", password: "" },
  });

  const standardMutation = useMutation({
    mutationFn: registerUser,
    onSuccess: async () => {
      await refreshAuth();
      navigate("/dashboard");
    },
  });

  const inviteMutation = useMutation({
    mutationFn: (values: InviteRegisterValues) =>
      registerViaInvite({ token: inviteToken, ...values }),
    onSuccess: async () => {
      await refreshAuth();
      navigate("/dashboard");
    },
  });

  const activeError = hasInvite ? inviteMutation.error : standardMutation.error;
  const errorMessage =
    activeError instanceof ApiError
      ? activeError.message
      : activeError
        ? "Registration failed."
        : null;

  return (
    <div className="mx-auto max-w-md py-6">
      <Card>
        <CardHeader>
          <div className="mb-2 flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10 text-primary">
            <UserPlus className="h-5 w-5" aria-hidden="true" />
          </div>
          <CardTitle>
            {hasInvite ? "Accept Family Invitation" : "Create your FamilyVault account"}
          </CardTitle>
          <CardDescription>
            {hasInvite
              ? "Complete your profile to join your family workspace."
              : "Passwords are hashed with Argon2id and never stored in plaintext."}
          </CardDescription>
        </CardHeader>

        <CardContent>
          {hasInvite && invitePreviewQuery.data && (
            <div className="mb-4 rounded-md border border-border bg-muted/50 p-3 text-sm">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium">{invitePreviewQuery.data.family_name}</span>
                <Badge variant="secondary">Role: {invitePreviewQuery.data.role}</Badge>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                Invited email: {invitePreviewQuery.data.invitee_email} (
                {invitePreviewQuery.data.status})
              </p>
            </div>
          )}

          {hasInvite && invitePreviewQuery.isError && (
            <Alert variant="error" className="mb-4">
              This invitation link is invalid or could not be loaded.
            </Alert>
          )}

          {errorMessage && (
            <Alert variant="error" className="mb-4">
              {errorMessage}
            </Alert>
          )}

          {hasInvite ? (
            <form
              className="space-y-4"
              onSubmit={inviteForm.handleSubmit((values) => inviteMutation.mutate(values))}
              noValidate
            >
              <div className="space-y-1.5">
                <label htmlFor="invite-name" className="text-sm font-medium">
                  Full Name
                </label>
                <Input id="invite-name" placeholder="Priya Gupta" {...inviteForm.register("full_name")} />
                {inviteForm.formState.errors.full_name && (
                  <p className="text-xs text-rose-600 dark:text-rose-400">
                    {inviteForm.formState.errors.full_name.message}
                  </p>
                )}
              </div>

              <div className="space-y-1.5">
                <label htmlFor="invite-password" className="text-sm font-medium">
                  Password (12+ characters with letters & numbers)
                </label>
                <div className="relative">
                  <Input
                    id="invite-password"
                    type={showPassword ? "text" : "password"}
                    className="pr-10"
                    {...inviteForm.register("password")}
                  />
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon"
                    className="absolute right-0 top-0 h-9 w-9 text-muted-foreground"
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    onClick={() => setShowPassword((prev) => !prev)}
                  >
                    {showPassword ? (
                      <EyeOff className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <Eye className="h-4 w-4" aria-hidden="true" />
                    )}
                  </Button>
                </div>
                {inviteForm.formState.errors.password && (
                  <p className="text-xs text-rose-600 dark:text-rose-400">
                    {inviteForm.formState.errors.password.message}
                  </p>
                )}
              </div>

              <Button
                type="submit"
                className="w-full"
                disabled={
                  inviteMutation.isPending ||
                  invitePreviewQuery.data?.status !== "pending"
                }
              >
                {inviteMutation.isPending ? "Creating account..." : "Join Family Workspace"}
              </Button>
            </form>
          ) : (
            <form
              className="space-y-4"
              onSubmit={standardForm.handleSubmit((values) => standardMutation.mutate(values))}
              noValidate
            >
              <div className="space-y-1.5">
                <label htmlFor="reg-email" className="text-sm font-medium">
                  Email
                </label>
                <Input
                  id="reg-email"
                  type="email"
                  placeholder="you@example.com"
                  {...standardForm.register("email")}
                />
                {standardForm.formState.errors.email && (
                  <p className="text-xs text-rose-600 dark:text-rose-400">
                    {standardForm.formState.errors.email.message}
                  </p>
                )}
              </div>

              <div className="space-y-1.5">
                <label htmlFor="reg-name" className="text-sm font-medium">
                  Full Name
                </label>
                <Input
                  id="reg-name"
                  placeholder="Aarav Sharma"
                  {...standardForm.register("full_name")}
                />
                {standardForm.formState.errors.full_name && (
                  <p className="text-xs text-rose-600 dark:text-rose-400">
                    {standardForm.formState.errors.full_name.message}
                  </p>
                )}
              </div>

              <div className="space-y-1.5">
                <label htmlFor="reg-password" className="text-sm font-medium">
                  Password (12+ characters with letters & numbers)
                </label>
                <div className="relative">
                  <Input
                    id="reg-password"
                    type={showPassword ? "text" : "password"}
                    className="pr-10"
                    {...standardForm.register("password")}
                  />
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon"
                    className="absolute right-0 top-0 h-9 w-9 text-muted-foreground"
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    onClick={() => setShowPassword((prev) => !prev)}
                  >
                    {showPassword ? (
                      <EyeOff className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <Eye className="h-4 w-4" aria-hidden="true" />
                    )}
                  </Button>
                </div>
                {standardForm.formState.errors.password && (
                  <p className="text-xs text-rose-600 dark:text-rose-400">
                    {standardForm.formState.errors.password.message}
                  </p>
                )}
              </div>

              <Button type="submit" className="w-full" disabled={standardMutation.isPending}>
                {standardMutation.isPending ? "Creating account..." : "Create Account"}
              </Button>
            </form>
          )}

          <p className="mt-4 text-center text-sm text-muted-foreground">
            Already have an account?{" "}
            <Link to="/login" className="font-medium text-primary hover:underline">
              Sign in
            </Link>
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
