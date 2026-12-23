import {
  Activity,
  Bell,
  FileLock2,
  FolderKanban,
  FolderSearch,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Moon,
  ScrollText,
  Settings,
  Share2,
  ShieldCheck,
  Sun,
  Unlock,
  UploadCloud,
  Users,
  X,
} from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { Link, NavLink, useLocation, useNavigate } from "react-router-dom";

import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { useAuth } from "@/lib/auth";
import { cn } from "@/lib/utils";

interface AppShellProps {
  children: ReactNode;
}

const THEME_STORAGE_KEY = "familyvault_theme_dark";

function readInitialDarkMode(): boolean {
  try {
    return window.localStorage.getItem(THEME_STORAGE_KEY) === "true";
  } catch {
    return false;
  }
}

interface NavGroup {
  label: string;
  items: Array<{
    to: string;
    label: string;
    icon: typeof LayoutDashboard;
  }>;
}

const AUTHENTICATED_NAV: NavGroup[] = [
  {
    label: "Documents",
    items: [
      { to: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
      { to: "/documents", label: "My Documents", icon: FileLock2 },
      { to: "/family-documents", label: "Family Documents", icon: FolderSearch },
      { to: "/shared", label: "Shared With Me", icon: Share2 },
      { to: "/categories", label: "Categories", icon: FolderKanban },
      { to: "/upload", label: "Upload Document", icon: UploadCloud },
    ],
  },
  {
    label: "Family & Oversight",
    items: [
      { to: "/families", label: "Family Members", icon: Users },
      { to: "/notifications", label: "Notifications", icon: Bell },
      { to: "/audit", label: "Activity & Audit Logs", icon: ScrollText },
    ],
  },
  {
    label: "Security & System",
    items: [
      { to: "/keys", label: "Vault Keys & Recovery", icon: KeyRound },
      { to: "/security", label: "Settings & Security", icon: Settings },
      { to: "/status", label: "System Status", icon: Activity },
    ],
  },
];

export function AppShell({ children }: AppShellProps) {
  const [dark, setDark] = useState<boolean>(() => readInitialDarkMode());
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const { profile, unlockedKey, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, dark ? "true" : "false");
    } catch {
      // Ignore storage access restriction
    }
  }, [dark]);

  useEffect(() => {
    setMobileMenuOpen(false);
  }, [location.pathname, location.search]);

  useEffect(() => {
    if (!mobileMenuOpen) return;
    const handleEsc = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMobileMenuOpen(false);
    };
    window.addEventListener("keydown", handleEsc);
    return () => window.removeEventListener("keydown", handleEsc);
  }, [mobileMenuOpen]);

  const handleLogout = async () => {
    setMobileMenuOpen(false);
    await logout();
    navigate("/login");
  };

  const sidebarLinkClass = ({ isActive }: { isActive: boolean }) =>
    cn(
      "flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
      isActive
        ? "bg-primary/10 text-primary"
        : "text-muted-foreground hover:bg-accent hover:text-foreground",
    );

  const guestLinkClass = ({ isActive }: { isActive: boolean }) =>
    cn(
      "rounded-md px-3 py-1.5 text-sm font-medium transition-colors",
      isActive ? "bg-accent text-foreground" : "text-muted-foreground hover:text-foreground",
    );

  if (!profile) {
    return (
      <div className="min-h-screen bg-background text-foreground">
        <header className="sticky top-0 z-30 border-b border-border bg-card/90 backdrop-blur">
          <div className="mx-auto flex h-16 max-w-5xl items-center justify-between gap-4 px-4 sm:px-6">
            <Link to="/login" className="flex items-center gap-3">
              <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-primary text-primary-foreground shadow-sm">
                <Lock className="h-4 w-4" aria-hidden="true" />
              </div>
              <div>
                <span className="text-base font-semibold tracking-tight">FamilyVault</span>
                <p className="text-xs text-muted-foreground">Private Digital Family Locker</p>
              </div>
            </Link>

            <div className="flex items-center gap-2">
              <nav aria-label="Guest navigation" className="flex items-center gap-1">
                <NavLink to="/login" className={guestLinkClass}>
                  Sign In
                </NavLink>
                <NavLink to="/register" className={guestLinkClass}>
                  Register
                </NavLink>
                <NavLink to="/status" className={guestLinkClass}>
                  System Status
                </NavLink>
              </nav>
              <Button
                type="button"
                variant="outline"
                size="icon"
                aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
                onClick={() => setDark((prev) => !prev)}
              >
                {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
              </Button>
            </div>
          </div>
        </header>

        <main className="mx-auto max-w-5xl px-4 py-8 sm:px-6">{children}</main>
      </div>
    );
  }

  const renderSidebarContent = (isMobileDrawer: boolean) => (
    <div className="flex h-full flex-col">
      <div className="flex h-16 items-center justify-between border-b border-border px-4">
        <Link to="/dashboard" className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-primary text-primary-foreground shadow-sm">
            <Lock className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <span className="block text-sm font-bold tracking-tight">FamilyVault</span>
            <span className="block text-[11px] text-muted-foreground">Zero-Knowledge E2EE</span>
          </div>
        </Link>
        {isMobileDrawer && (
          <Button
            type="button"
            variant="ghost"
            size="icon"
            aria-label="Close navigation menu"
            onClick={() => setMobileMenuOpen(false)}
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </Button>
        )}
      </div>

      <nav
        aria-label={isMobileDrawer ? "Mobile primary navigation" : "Primary"}
        className="flex-1 space-y-5 overflow-y-auto px-3 py-4"
      >
        {AUTHENTICATED_NAV.map((group) => (
          <div key={group.label} className="space-y-1">
            <p className="px-3 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
              {group.label}
            </p>
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink key={item.to} to={item.to} className={sidebarLinkClass}>
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span className="truncate">{item.label}</span>
                  </NavLink>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="border-t border-border p-3 space-y-2">
        <Link
          to="/keys"
          className="flex items-center justify-between rounded-lg border border-border bg-muted/40 px-3 py-2 text-xs transition-colors hover:bg-accent"
        >
          <span className="inline-flex items-center gap-1.5 font-medium">
            {unlockedKey ? (
              <Unlock className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
            ) : (
              <Lock className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" aria-hidden="true" />
            )}
            {unlockedKey ? `Vault Unlocked (v${unlockedKey.keyVersion})` : "Vault Keys Locked"}
          </span>
          <Badge variant={unlockedKey ? "success" : "warning"}>
            {unlockedKey ? "Active" : "Unlock"}
          </Badge>
        </Link>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-background text-foreground">
      {/* Persistent Desktop Sidebar */}
      <aside className="hidden lg:fixed lg:inset-y-0 lg:z-30 lg:flex lg:w-64 lg:flex-col lg:border-r lg:border-border lg:bg-card">
        {renderSidebarContent(false)}
      </aside>

      {/* Responsive Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Mobile navigation"
          className="fixed inset-0 z-50 flex lg:hidden"
        >
          <div
            className="fixed inset-0 bg-black/50 backdrop-blur-sm"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-10 flex w-72 max-w-[85vw] flex-col border-r border-border bg-card shadow-xl">
            {renderSidebarContent(true)}
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex min-h-screen flex-col lg:pl-64">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-3 border-b border-border bg-card/90 px-4 backdrop-blur sm:px-6">
          <div className="flex items-center gap-2.5">
            <Button
              type="button"
              variant="outline"
              size="icon"
              className="lg:hidden"
              aria-label="Open navigation menu"
              onClick={() => setMobileMenuOpen(true)}
            >
              <Menu className="h-4 w-4" aria-hidden="true" />
            </Button>
            <Link to="/dashboard" className="flex items-center gap-2 lg:hidden">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary text-primary-foreground">
                <Lock className="h-3.5 w-3.5" aria-hidden="true" />
              </div>
              <span className="text-sm font-bold tracking-tight">FamilyVault</span>
            </Link>
            <Badge variant="secondary" className="hidden gap-1 sm:inline-flex">
              <ShieldCheck className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
              {profile.user.full_name}
            </Badge>
          </div>

          <div className="flex items-center gap-2">
            <Link
              to="/upload"
              className={cn(buttonVariants({ size: "sm" }), "hidden sm:inline-flex")}
            >
              <UploadCloud className="h-3.5 w-3.5" aria-hidden="true" />
              Upload Document
            </Link>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={handleLogout}
              aria-label="Sign out"
            >
              <LogOut className="h-4 w-4" aria-hidden="true" />
              <span className="hidden sm:inline">Sign Out</span>
            </Button>
            <Button
              type="button"
              variant="outline"
              size="icon"
              aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
              onClick={() => setDark((prev) => !prev)}
            >
              {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </Button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {children}
        </main>
      </div>
    </div>
  );
}
