import { useQuery } from "@tanstack/react-query";
import { ArrowRight, FolderKanban } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState, LoadingState, PageHeader } from "@/components/ui/page-header";
import { Select } from "@/components/ui/select";
import { fetchCategorySummary, fetchFamilies } from "@/lib/api";

export function CategoriesPage() {
  const [selectedFamilyId, setSelectedFamilyId] = useState("");
  const familiesQuery = useQuery({
    queryKey: ["families"],
    queryFn: fetchFamilies,
  });

  const activeFamily =
    familiesQuery.data?.find((f) => f.id === selectedFamilyId) ?? familiesQuery.data?.[0];
  const familyId = activeFamily?.id ?? "";

  const categoriesQuery = useQuery({
    queryKey: ["documents", familyId, "categories-summary"],
    queryFn: () => fetchCategorySummary(familyId),
    enabled: Boolean(familyId),
  });

  if (familiesQuery.isLoading) {
    return <LoadingState message="Loading categories..." />;
  }

  if (!activeFamily) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Document Categories"
          description="Browse accessible owned and shared documents organized by family locker category."
        />
        <EmptyState
          icon={FolderKanban}
          title="No Family Workspace Yet"
          description="Create or join a family workspace on your Dashboard first."
          action={
            <Link to="/dashboard" className={buttonVariants({ size: "sm" })}>
              Go to Dashboard
            </Link>
          }
        />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Document Categories"
        description="Browse accessible owned and shared documents organized by family locker category."
        breadcrumbs={[{ label: "Dashboard", to: "/dashboard" }, { label: "Categories" }]}
        actions={
          familiesQuery.data && familiesQuery.data.length > 1 ? (
            <Select
              aria-label="Select family workspace"
              value={familyId}
              onChange={(e) => setSelectedFamilyId(e.target.value)}
              className="w-48"
            >
              {familiesQuery.data.map((f) => (
                <option key={f.id} value={f.id}>
                  {f.name}
                </option>
              ))}
            </Select>
          ) : undefined
        }
      />

      {categoriesQuery.isError && (
        <Alert variant="error">Unable to load category counts right now.</Alert>
      )}

      {categoriesQuery.isLoading ? (
        <LoadingState message="Counting documents per category..." />
      ) : (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {(categoriesQuery.data ?? []).map((cat) => (
            <Card key={cat.value} className="transition-shadow hover:shadow-md">
              <CardHeader className="pb-3">
                <div className="flex items-center justify-between">
                  <FolderKanban className="h-4 w-4 text-primary" aria-hidden="true" />
                  <Badge variant={cat.count > 0 ? "default" : "secondary"}>{cat.count}</Badge>
                </div>
                <CardTitle className="pt-2 text-base">{cat.label}</CardTitle>
              </CardHeader>
              <CardContent>
                <Link
                  to={`/documents?category=${encodeURIComponent(cat.value)}`}
                  className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
                >
                  Filter documents
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Link>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
