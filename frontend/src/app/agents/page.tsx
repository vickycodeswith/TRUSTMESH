import { AgentMarketplace } from "@/components/agent-marketplace";

export default function AgentsPage() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-white">
          Agent Marketplace
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Discover registered agents enforcing organization visibility, active
          JWS-signed Ed25519 AgentCards, and independent trust eligibility.
        </p>
      </div>
      <AgentMarketplace />
    </div>
  );
}
