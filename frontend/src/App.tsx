import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useState } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";

import { AppShell } from "@/components/layout/app-shell";
import { ToastProvider } from "@/components/ui/toast";
import { AuthProvider, GuestOnlyRoute, ProtectedRoute } from "@/lib/auth";
import { AuditPage } from "@/pages/audit-page";
import { CategoriesPage } from "@/pages/categories-page";
import { DashboardPage } from "@/pages/dashboard-page";
import { DocumentDetailsPage } from "@/pages/document-details-page";
import { DocumentSharePage } from "@/pages/document-share-page";
import { DocumentsPage } from "@/pages/documents-page";
import { FamilyDocumentsPage } from "@/pages/family-documents-page";
import { FamilyPage } from "@/pages/family-page";
import { HomePage } from "@/pages/home-page";
import { LoginPage } from "@/pages/login-page";
import { NotificationsPage } from "@/pages/notifications-page";
import { RegisterPage } from "@/pages/register-page";
import { SecurityPage } from "@/pages/security-page";
import { SharedWithMePage } from "@/pages/shared-with-me-page";
import { UploadPage } from "@/pages/upload-page";
import { VaultKeysPage } from "@/pages/vault-keys-page";

export function App() {
  const [queryClient] = useState(() => new QueryClient());

  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <ToastProvider>
          <AuthProvider>
            <AppShell>
              <Routes>
                <Route path="/" element={<Navigate to="/dashboard" replace />} />
                <Route path="/status" element={<HomePage />} />
                <Route
                  path="/login"
                  element={
                    <GuestOnlyRoute>
                      <LoginPage />
                    </GuestOnlyRoute>
                  }
                />
                <Route
                  path="/register"
                  element={
                    <GuestOnlyRoute>
                      <RegisterPage />
                    </GuestOnlyRoute>
                  }
                />
                <Route
                  path="/dashboard"
                  element={
                    <ProtectedRoute>
                      <DashboardPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/documents"
                  element={
                    <ProtectedRoute>
                      <DocumentsPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/family-documents"
                  element={
                    <ProtectedRoute>
                      <FamilyDocumentsPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/upload"
                  element={
                    <ProtectedRoute>
                      <UploadPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/shared"
                  element={
                    <ProtectedRoute>
                      <SharedWithMePage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/categories"
                  element={
                    <ProtectedRoute>
                      <CategoriesPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/notifications"
                  element={
                    <ProtectedRoute>
                      <NotificationsPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/families/:familyId/documents/:documentId"
                  element={
                    <ProtectedRoute>
                      <DocumentDetailsPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/families/:familyId/documents/:documentId/share"
                  element={
                    <ProtectedRoute>
                      <DocumentSharePage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/families"
                  element={
                    <ProtectedRoute>
                      <FamilyPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/families/:familyId"
                  element={
                    <ProtectedRoute>
                      <FamilyPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/keys"
                  element={
                    <ProtectedRoute>
                      <VaultKeysPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/security"
                  element={
                    <ProtectedRoute>
                      <SecurityPage />
                    </ProtectedRoute>
                  }
                />
                <Route
                  path="/audit"
                  element={
                    <ProtectedRoute>
                      <AuditPage />
                    </ProtectedRoute>
                  }
                />
                <Route path="*" element={<Navigate to="/dashboard" replace />} />
              </Routes>
            </AppShell>
          </AuthProvider>
        </ToastProvider>
      </BrowserRouter>
    </QueryClientProvider>
  );
}

export default App;
