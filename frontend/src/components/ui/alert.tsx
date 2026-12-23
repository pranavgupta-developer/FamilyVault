import { AlertCircle, AlertTriangle, CheckCircle2, Info } from "lucide-react";
import { type ReactNode } from "react";

import { cn } from "@/lib/utils";

export interface AlertProps {
  variant?: "error" | "success" | "warning" | "info";
  title?: string;
  children: ReactNode;
  className?: string;
}

const ALERT_STYLES = {
  error: "border-destructive/35 bg-destructive/10 text-rose-700 dark:text-rose-300",
  success: "border-emerald-500/35 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300",
  warning: "border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-300",
  info: "border-primary/25 bg-primary/5 text-foreground",
} as const;

const ALERT_ICONS = {
  error: AlertCircle,
  success: CheckCircle2,
  warning: AlertTriangle,
  info: Info,
} as const;

export function Alert({ variant = "info", title, children, className }: AlertProps) {
  const Icon = ALERT_ICONS[variant];
  const isUrgent = variant === "error" || variant === "warning";

  return (
    <div
      role={isUrgent ? "alert" : "status"}
      className={cn(
        "flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 text-sm",
        ALERT_STYLES[variant],
        className,
      )}
    >
      <Icon className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      <div className="min-w-0 flex-1 space-y-0.5">
        {title && <p className="font-semibold leading-tight">{title}</p>}
        <div className="leading-relaxed">{children}</div>
      </div>
    </div>
  );
}
