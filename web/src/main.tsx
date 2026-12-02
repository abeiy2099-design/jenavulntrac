import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { lazy, StrictMode, Suspense } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Link, Navigate, Route, Routes } from "react-router-dom";
import { ApiError } from "./api";
import { SessionProvider } from "./auth";
import { AppShell } from "./components/Shell";
import { Spinner } from "./components/ui";
import "./index.css";
import Landing from "./pages/Landing";
import { Forgot, Login, Register, ResetPassword, VerifyEmail } from "./pages/Auth";

const Dashboard = lazy(() => import("./pages/Dashboard"));
const Projects = lazy(() => import("./pages/Projects"));
const ProjectPage = lazy(() => import("./pages/ProjectPage"));
const Findings = lazy(() => import("./pages/Findings"));
const FindingPage = lazy(() => import("./pages/FindingPage"));
const ScanPage = lazy(() => import("./pages/ScanPage"));
const Settings = lazy(() => import("./pages/Settings"));
const Legal = lazy(() => import("./pages/Legal"));
const Guide = lazy(() => import("./pages/Guide"));

const qc = new QueryClient({
  defaultOptions: {
    queries: { retry: (n, e) => !(e instanceof ApiError && e.status < 500) && n < 2, refetchOnWindowFocus: false },
  },
});

function NotFound() {
  return (
    <div className="mx-auto max-w-md px-4 py-24 text-center">
      <h1 className="text-2xl font-semibold">Page not found</h1>
      <p className="mt-2 text-muted"><Link to="/">Back to the home page</Link></p>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={qc}>
      <BrowserRouter>
        <SessionProvider>
          <Suspense fallback={<Spinner />}>
            <Routes>
              <Route path="/" element={<Landing />} />
              <Route path="/login" element={<Login />} />
              <Route path="/register" element={<Register />} />
              <Route path="/forgot" element={<Forgot />} />
              <Route path="/reset-password" element={<ResetPassword />} />
              <Route path="/verify-email" element={<VerifyEmail />} />
              <Route path="/legal/:page" element={<Legal />} />
              <Route path="/demo" element={<Navigate to="/app?org=demo" replace />} />
              <Route path="/app" element={<AppShell />}>
                <Route index element={<Dashboard />} />
                <Route path="projects" element={<Projects />} />
                <Route path="projects/:id" element={<ProjectPage />} />
                <Route path="findings" element={<Findings />} />
                <Route path="findings/:id" element={<FindingPage />} />
                <Route path="scans/:id" element={<ScanPage />} />
                <Route path="settings" element={<Settings />} />
                <Route path="guide" element={<Guide />} />
              </Route>
              <Route path="*" element={<NotFound />} />
            </Routes>
          </Suspense>
        </SessionProvider>
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
