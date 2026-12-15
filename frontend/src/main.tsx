import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Route, Routes } from "react-router";
import AppShell from "@/components/AppShell";
import Dashboard from "@/app/page";
import Login from "@/app/login/page";
import CheckMessage from "@/app/check/message/page";
import AuditSkill from "@/app/audit/skill/page";
import AuditMcp from "@/app/audit/mcp/page";
import Scans from "@/app/scans/page";
import AnalysisDetail from "@/app/analyses/[id]/page";
import Exposure from "@/app/exposure/page";
import Findings from "@/app/findings/page";
import FindingDetail from "@/app/findings/[id]/page";
import Assets from "@/app/assets/page";
import Events from "@/app/events/page";
import EventDetail from "@/app/events/[id]/page";
import AuditLog from "@/app/audit-log/page";
import Federation from "@/app/federation/page";
import Settings from "@/app/settings/page";
import Knowledge from "@/app/knowledge/page";
import Account from "@/app/account/page";
import AccountAccept from "@/app/account/accept/page";
import Members from "@/app/members/page";
import Tasks from "@/app/tasks/page";
import Setup from "@/app/setup/page";
import NotFound from "@/app/not-found";
import "@/app/globals.css";

// Same URLs as the former Next.js app router (src/app/**/page.tsx), so links from the browser extension
// (e.g. /audit/skill?source=github&repo=...) and bookmarks keep working.
const ROUTES: [string, React.ComponentType][] = [
  ["/", Dashboard],
  ["/login", Login],
  ["/check/message", CheckMessage],
  ["/audit/skill", AuditSkill],
  ["/audit/mcp", AuditMcp],
  ["/scans", Scans],
  ["/analyses/:id", AnalysisDetail],
  ["/exposure", Exposure],
  ["/findings", Findings],
  ["/findings/:id", FindingDetail],
  ["/assets", Assets],
  ["/events", Events],
  ["/events/:id", EventDetail],
  ["/audit-log", AuditLog],
  ["/federation", Federation],
  ["/settings", Settings],
  ["/knowledge", Knowledge],
  ["/account", Account],
  ["/account/accept", AccountAccept],
  ["/members", Members],
  ["/tasks", Tasks],
  ["/setup", Setup],
];

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter>
      <AppShell>
        <Routes>
          {ROUTES.map(([path, Page]) => (
            <Route key={path} path={path} element={<Page />} />
          ))}
          <Route path="*" element={<NotFound />} />
        </Routes>
      </AppShell>
    </BrowserRouter>
  </StrictMode>,
);
