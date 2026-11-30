import { useSession } from "../auth";
import FindingsTable from "../components/FindingsTable";

export default function Findings() {
  const { org } = useSession();
  if (!org) return null;
  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Findings</h1>
        <p className="text-sm text-muted">Everything open across all projects, most urgent first.</p>
      </div>
      <FindingsTable scope={{ kind: "org", id: org.id }} />
    </div>
  );
}
