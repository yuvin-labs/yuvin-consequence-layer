import { Route, Routes } from "./router";
import { ProductShell } from "./ProductShell";
import { ConsoleNext } from "../screens/ConsoleNext";
import { ConnectorWorkspace } from "../screens/ConnectorWorkspace";

export function App() {
  return (
    <ProductShell>
      <Routes>
        <Route path="/" element={<ConsoleNext />} />
        <Route path="/work-queue" element={<ConsoleNext focus="work_queue" />} />
        <Route path="/workflow-packs" element={<ConsoleNext focus="workflow_packs" />} />
        <Route path="/safety-cases" element={<ConsoleNext focus="safety_cases" />} />
        <Route path="/action-cases" element={<ConsoleNext focus="action_cases" />} />
        <Route path="/guardrails" element={<ConsoleNext focus="guardrails" />} />
        <Route path="/integrations" element={<ConnectorWorkspace />} />
        <Route path="/integrations/:connectorId" element={<ConnectorWorkspace />} />
        <Route path="/operations" element={<ConsoleNext focus="operations" />} />
        <Route path="/audit" element={<ConsoleNext focus="audit" />} />
        <Route path="/readiness" element={<ConsoleNext focus="readiness" />} />
        <Route path="/release" element={<ConsoleNext focus="release" />} />
        <Route path="/developer" element={<ConsoleNext focus="developer" />} />
      </Routes>
    </ProductShell>
  );
}
