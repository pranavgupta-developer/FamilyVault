import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation } from "@tanstack/react-query";
import { Eye, EyeOff, Lock, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { Link, useNavigate } from "react-router-dom";
import { z } from "zod";

import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { ApiError, loginUser, verifyMfaLogin } from "@/lib/api";
import { useAuth } from "@/lib/auth";

const loginSchema = z.object({
  email: z.string().email("Enter a valid email address."),
  password: z.string().min(1, "Password is required."),
});

const mfaSchema = z.object({
  code: z.string().regex(/^\d{6}$/, "Enter the 6-digit authenticator code."),
});

type LoginFormValues = z.infer<typeof loginSchema>;
type MfaFormValues = z.infer<typeof mfaSchema>;

export function LoginPage() {
  const navigate = useNavigate();
  const { refreshAuth } = useAuth();
  const [mfaChallengeToken, setMfaChallengeToken] = useState<string | null>(null);
  const [showPassword, setShowPassword] = useState(false);

  const form = useForm<LoginFormValues>({
    resolver: zodResolver(loginSchema),
    defaultValues: { email: "", password: "" },
  });

  const mfaForm = useForm<MfaFormValues>({
    resolver: zodResolver(mfaSchema),
    defaultValues: { code: "" },
  });

  const mutation = useMutation({
    mutationFn: loginUser,
    onSuccess: async (result) => {
      if (result.mfa_required) {
        setMfaChallengeToken(result.mfa_challenge_token);
        return;
      }
      await refreshAuth();
      navigate("/dashboard");
    },
  });

  const mfaMutation = useMutation({
    mutationFn: (values: MfaFormValues) =>
      verifyMfaLogin({ mfa_challenge_token: mfaChallengeToken ?? "", code: values.code }),
    onSuccess: async () => {
      await refreshAuth();
      navigate("/dashboard");
    },
  });

  const activeError = mfaChallengeToken ? mfaMutation.error : mutation.error;
  const errorMessage =
    activeError instanceof ApiError
      ? activeError.message
      : activeError
        ? "Unable to sign in right now."
        : null;

  return (
    <div className="mx-auto max-w-md py-6">
      <Card>
        <CardHeader>
          <div className="mb-2 flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10 text-primary">
            {mfaChallengeToken ? (
              <ShieldCheck className="h-5 w-5" aria-hidden="true" />
            ) : (
              <Lock className="h-5 w-5" aria-hidden="true" />
            )}
          </div>
          <CardTitle>
            {mfaChallengeToken ? "Two-Factor Verification" : "Sign in to FamilyVault"}
          </CardTitle>
          <CardDescription>
            {mfaChallengeToken
              ? "Enter the 6-digit code from your authenticator app to complete sign-in."
              : "Access your private family locker with your individual account."}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {errorMessage && (
            <Alert variant="error" className="mb-4">
              {errorMessage}
            </Alert>
          )}

          {mfaChallengeToken ? (
            <form
              className="space-y-4"
              onSubmit={mfaForm.handleSubmit((values) => mfaMutation.mutate(values))}
              noValidate
            >
              <div className="space-y-1.5">
                <label htmlFor="mfa-code" className="text-sm font-medium">
                  Authenticator Code
                </label>
                <Input
                  id="mfa-code"
                  inputMode="numeric"
                  placeholder="123456"
                  maxLength={6}
                  {...mfaForm.register("code")}
                />
                {mfaForm.formState.errors.code && (
                  <p className="text-xs text-rose-600 dark:text-rose-400">
                    {mfaForm.formState.errors.code.message}
                  </p>
                )}
              </div>

              <div className="flex gap-2">
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => {
                    setMfaChallengeToken(null);
                    mfaForm.reset();
                  }}
                >
                  Back
                </Button>
                <Button type="submit" className="flex-1" disabled={mfaMutation.isPending}>
                  {mfaMutation.isPending ? "Verifying..." : "Verify & Sign In"}
                </Button>
              </div>
            </form>
          ) : (
            <form
              className="space-y-4"
              onSubmit={form.handleSubmit((values) => mutation.mutate(values))}
              noValidate
            >
              <div className="space-y-1.5">
                <label htmlFor="login-email" className="text-sm font-medium">
                  Email
                </label>
                <Input
                  id="login-email"
                  type="email"
                  autoComplete="email"
                  placeholder="you@example.com"
                  {...form.register("email")}
                />
                {form.formState.errors.email && (
                  <p className="text-xs text-rose-600 dark:text-rose-400">
                    {form.formState.errors.email.message}
                  </p>
                )}
              </div>

              <div className="space-y-1.5">
                <label htmlFor="login-password" className="text-sm font-medium">
                  Password
                </label>
                <div className="relative">
                  <Input
                    id="login-password"
                    type={showPassword ? "text" : "password"}
                    autoComplete="current-password"
                    className="pr-10"
                    {...form.register("password")}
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
                {form.formState.errors.password && (
                  <p className="text-xs text-rose-600 dark:text-rose-400">
                    {form.formState.errors.password.message}
                  </p>
                )}
              </div>

              <Button type="submit" className="w-full" disabled={mutation.isPending}>
                {mutation.isPending ? "Signing in..." : "Sign In"}
              </Button>
            </form>
          )}

          <p className="mt-4 text-center text-sm text-muted-foreground">
            New to FamilyVault?{" "}
            <Link to="/register" className="font-medium text-primary hover:underline">
              Create an account
            </Link>
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
